-- B-brug v3.1, P5: collaties, één SELECT in brug_uitgifte, binaire gelijkheid op A.
-- Idempotent; geen wachtwoorden, geen geheimen, geen gebruikers aanmaken of verwijderen, geen grant op een A-tabel.
-- Volgorde: bij een bestaande v3-database alleen dit bestand (na 05). Bij een nieuwe opzet: 01, 02, 02b, 03, 05, 06.
-- Het A-schema heet pp_test_a (zoals in 02, 02b en 03); in productie heeft het een andere naam. Dat wordt hier
-- niet aangepast.
--
-- Wat er verandert:
-- 1. bridge_tokens: comm van latin1_swedish_ci (hoofdletterongevoelig) naar ascii_bin; token_hash, sessie_hash en
--    challenge_hash waren al ascii_bin en worden met dezelfde definitie opnieuw vastgelegd.
-- 2. brug_uitgifte, brug_lees_begin en brug_lees_complete opnieuw, met:
--    - parameters en de lokale variabele voor comm in CHARACTER SET ascii. Gemeten (testopstelling, EXPLAIN in een procedure):
--      met de standaard utf8mb4 zet MySQL de latin1-kolom om en gebruikt het de primaire sleutel van sessions niet
--      (type ALL/index), en de DELETE in brug_uitgifte scande heel bridge_tokens (type ALL). Met ascii-parameters wordt
--      de index gebruikt (const/eq_ref, range op uq_bridge_comm). Het sessie-id en comm zijn in B al ASCII (sessie-id
--      [!-~]{1,64}, comm 16 hex);
--    - naast de bestaande gelijkheid op een A-kolom (hoofdletterongevoelig in de testopstelling: latin1_swedish_ci) een tweede,
--      binaire gelijkheid (BINARY kolom = BINARY parameter); de eerste houdt de index bruikbaar;
--    - in brug_uitgifte één SELECT ... LIMIT 2 met teller in plaats van COUNT en daarna SELECT (een wijziging tussen de
--      twee lezingen kan zo geen verkeerde NULL of fout 1172 meer geven). Gedrag blijft fail-closed: 0 treffers
--      SESSIE_ONBEKEND, meer dan 1 ONVERWACHT_AANTAL, 1 treffer zoals v3.
--    Al het andere in de drie procedures is gelijk aan v3 (02-leesvormen.sql, 02b-uitgifte-opruimen.sql), ook de klok.
--    brug_opruimen en v3c_lees_sessie worden niet aangeraakt.
-- 3. DROP PROCEDURE neemt de EXECUTE-rechten op die procedures mee; ze komen hier terug (zelfde set als 03 en 05).

-- 1. collaties
ALTER TABLE prismid.bridge_tokens
  MODIFY token_hash     CHAR(64)     CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  MODIFY comm           VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  MODIFY sessie_hash    CHAR(64)     CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  MODIFY challenge_hash CHAR(64)     CHARACTER SET ascii COLLATE ascii_bin NULL;

-- 2. procedures
DROP PROCEDURE IF EXISTS prismid.brug_lees_begin;
DROP PROCEDURE IF EXISTS prismid.brug_lees_complete;
DROP PROCEDURE IF EXISTS prismid.brug_uitgifte;
DELIMITER //

CREATE DEFINER = 'prismid_def'@'localhost' PROCEDURE prismid.brug_lees_begin(
    IN p_comm VARCHAR(128) CHARACTER SET ascii, IN p_token VARCHAR(64) CHARACTER SET ascii, IN p_nu BIGINT)
  SQL SECURITY DEFINER READS SQL DATA
BEGIN
  DECLARE EXIT HANDLER FOR SQLEXCEPTION
  BEGIN
    ROLLBACK;
    RESIGNAL;
  END;
  COMMIT;
  SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
  START TRANSACTION READ ONLY;
  SELECT s.status, s.aangemaakt, SHA2(s.sessie_id, 256) AS sessie_hash,
         c.credential_id, c.wprf_salt, c.tag_id
    FROM pp_test_a.credentials c
    LEFT JOIN pp_test_a.sessions s ON s.comm = c.commitment
   WHERE c.commitment = p_comm AND BINARY c.commitment = BINARY p_comm
     AND EXISTS (SELECT 1 FROM prismid.bridge_tokens t
                  WHERE t.token_hash = SHA2(p_token, 256) AND t.comm = p_comm
                    AND t.gebruikt_op IS NULL AND t.verloopt > p_nu);
  COMMIT;
END//

CREATE DEFINER = 'prismid_def'@'localhost' PROCEDURE prismid.brug_lees_complete(
    IN p_comm VARCHAR(128) CHARACTER SET ascii, IN p_token VARCHAR(64) CHARACTER SET ascii, IN p_nu BIGINT)
  SQL SECURITY DEFINER READS SQL DATA
BEGIN
  DECLARE EXIT HANDLER FOR SQLEXCEPTION
  BEGIN
    ROLLBACK;
    RESIGNAL;
  END;
  COMMIT;
  SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
  START TRANSACTION READ ONLY;
  SELECT s.status, s.aangemaakt, SHA2(s.sessie_id, 256) AS sessie_hash,
         c.credential_id, c.public_key, c.poseidon_c
    FROM pp_test_a.credentials c
    LEFT JOIN pp_test_a.sessions s ON s.comm = c.commitment
   WHERE c.commitment = p_comm AND BINARY c.commitment = BINARY p_comm
     AND EXISTS (SELECT 1 FROM prismid.bridge_tokens t
                  WHERE t.token_hash = SHA2(p_token, 256) AND t.comm = p_comm
                    AND t.gebruikt_op = p_nu);
  COMMIT;
END//

CREATE DEFINER = 'prismid_def'@'localhost' PROCEDURE prismid.brug_uitgifte(
    IN p_sessie_id VARCHAR(64) CHARACTER SET ascii, IN p_token_hash VARCHAR(64) CHARACTER SET ascii, IN p_service_id VARCHAR(64),
    IN p_nu BIGINT, IN p_ttl_ms BIGINT, IN p_max_leeftijd_ms BIGINT)
  SQL SECURITY DEFINER MODIFIES SQL DATA
BEGIN
  DECLARE v_db_nu BIGINT;
  DECLARE v_aantal INT DEFAULT 0;
  DECLARE v_dienst INT DEFAULT 0;
  DECLARE v_status VARCHAR(16);
  DECLARE v_comm VARCHAR(128) CHARACTER SET ascii;
  DECLARE v_aangemaakt BIGINT;
  DECLARE v_c VARCHAR(80);
  DECLARE v_code VARCHAR(32) DEFAULT 'ONVERWACHT';
  DECLARE EXIT HANDLER FOR SQLEXCEPTION
  BEGIN
    ROLLBACK;
    RESIGNAL;
  END;
  COMMIT;
  SET v_db_nu = CAST(ROUND(UNIX_TIMESTAMP(NOW(3)) * 1000) AS SIGNED);
  stap: BEGIN
    IF p_sessie_id IS NULL OR p_token_hash IS NULL OR p_service_id IS NULL OR p_nu IS NULL
       OR p_ttl_ms IS NULL OR p_max_leeftijd_ms IS NULL
       OR NOT REGEXP_LIKE(p_token_hash, '^[0-9a-f]{64}$', 'c')
       OR NOT REGEXP_LIKE(p_sessie_id, '^[!-~]{1,64}$', 'c') THEN
      SET v_code = 'INVOER'; LEAVE stap;
    END IF;
    -- Bovengrenzen gelijk aan controleerConfig in config.mjs (TTL <= 10 min, sessieleeftijd <= 24 u).
    IF p_ttl_ms < 1 OR p_ttl_ms > 600000 OR p_max_leeftijd_ms < 1 OR p_max_leeftijd_ms > 86400000 THEN
      SET v_code = 'INSTELLING'; LEAVE stap;
    END IF;
    -- De klok van B mag hooguit 30 s van de databaseklok afwijken (ongewijzigd t.o.v. v3).
    IF ABS(p_nu - v_db_nu) > 30000 THEN
      SET v_code = 'KLOK'; LEAVE stap;
    END IF;
    SELECT COUNT(*) INTO v_dienst FROM prismid.services
     WHERE service_id = p_service_id AND ingetrokken IS NULL;
    IF v_dienst <> 1 THEN
      SET v_code = 'DIENST'; LEAVE stap;
    END IF;
    -- Lezen van A zoals v3c_lees_sessie: dezelfde join, dezelfde kolommen, niet-lockend.
    -- v3.1: één SELECT met LIMIT 2 en teller; bij precies één treffer zijn de MAX-waarden die van die ene rij.
    SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
    START TRANSACTION READ ONLY;
    SELECT COUNT(*), MAX(x.status), MAX(x.comm), MAX(x.aangemaakt), MAX(x.poseidon_c)
      INTO v_aantal, v_status, v_comm, v_aangemaakt, v_c
      FROM (SELECT s.status, s.comm, s.aangemaakt, c.poseidon_c
              FROM pp_test_a.sessions s
              LEFT JOIN pp_test_a.credentials c ON c.commitment = s.comm
             WHERE s.sessie_id = p_sessie_id AND BINARY s.sessie_id = BINARY p_sessie_id
             LIMIT 2) x;
    COMMIT;
    IF v_aantal = 0 THEN
      SET v_code = 'SESSIE_ONBEKEND'; LEAVE stap;
    END IF;
    IF v_aantal <> 1 THEN
      SET v_code = 'ONVERWACHT_AANTAL'; LEAVE stap;
    END IF;
    IF v_status IS NULL OR v_status <> 'geldig' THEN
      SET v_code = 'SESSIE_NIET_GELDIG'; LEAVE stap;
    END IF;
    -- 0 <= leeftijd < max; onleesbaar of toekomstig = te oud (zoals sessieOk in brug.mjs).
    IF v_aangemaakt IS NULL OR p_nu - v_aangemaakt < 0 OR p_nu - v_aangemaakt >= p_max_leeftijd_ms THEN
      SET v_code = 'SESSIE_TE_OUD'; LEAVE stap;
    END IF;
    IF v_c IS NULL OR NOT REGEXP_LIKE(v_c, '^[0-9]{1,77}$', 'c') THEN
      SET v_code = 'C_ONTBREEKT'; LEAVE stap;
    END IF;
    IF v_comm IS NULL OR v_comm = '' THEN
      SET v_code = 'ONVERWACHT'; LEAVE stap;
    END IF;
    -- Vervangen: het bestaande token van deze comm weg en het nieuwe erin, in één transactie (ongewijzigd t.o.v. v3).
    SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
    START TRANSACTION;
    DELETE FROM prismid.bridge_tokens WHERE comm = v_comm;
    INSERT INTO prismid.bridge_tokens (token_hash, comm, sessie_hash, service_id, challenge_hash, verloopt, gebruikt_op, geslaagd_op)
      VALUES (p_token_hash, v_comm, SHA2(p_sessie_id, 256), p_service_id, NULL, p_nu + p_ttl_ms, NULL, NULL);
    COMMIT;
    SET v_code = 'OK';
  END stap;
  SELECT v_code AS code;
END//

DELIMITER ;

-- 3. EXECUTE-rechten terug (dezelfde set als 03-rechten.sql en 05-v3-migratie.sql; geen A-recht)
GRANT EXECUTE ON PROCEDURE prismid.brug_lees_begin    TO 'prismid_def'@'localhost';
GRANT EXECUTE ON PROCEDURE prismid.brug_lees_complete TO 'prismid_def'@'localhost';
GRANT EXECUTE ON PROCEDURE prismid.brug_uitgifte      TO 'prismid_def'@'localhost';
GRANT EXECUTE ON PROCEDURE prismid.brug_lees_begin    TO 'prismid_b'@'localhost';
GRANT EXECUTE ON PROCEDURE prismid.brug_lees_complete TO 'prismid_b'@'localhost';
GRANT EXECUTE ON PROCEDURE prismid.brug_uitgifte      TO 'prismid_b'@'localhost';
