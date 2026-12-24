-- B-brug v3 (C+): uitgifte en opruimen als procedures, zodat prismid_b geen INSERT en
-- geen DELETE op prismid.bridge_tokens meer nodig heeft. Zelfde stijl als 02-leesvormen.sql: DEFINER prismid_def,
-- SQL SECURITY DEFINER, COMMIT aan het begin, EXIT HANDLER die terugdraait en de fout doorgeeft.
-- A wordt alleen gelezen, met dezelfde kolommen als v3c_lees_sessie (sessions: sessie_id, status, comm, aangemaakt;
-- credentials: commitment, poseidon_c), in een eigen READ ONLY-transactie met READ COMMITTED en SELECT ... INTO
-- (niet-lockend; geen INSERT ... SELECT, dat in REPEATABLE READ gedeelde locks op A-rijen zet). Geen nieuwe grant op A.
-- Beide procedures geven alleen een vaste code of een aantal terug, nooit een waarde.
-- Tijden in ms. p_nu komt van de applicatieklok, maar wordt begrensd met de databaseklok (zie per procedure).
-- Het A-schema heet in deze bestanden pp_test_a; in productie heeft het een andere naam.
DROP PROCEDURE IF EXISTS prismid.brug_uitgifte;
DROP PROCEDURE IF EXISTS prismid.brug_opruimen;
DELIMITER //

-- brug_uitgifte: invoer het ruwe sessie-id, de hash van het nieuwe token (B maakt het token), de dienst, de klok van B,
-- en de twee instellingen uit config.mjs (TTL en maximale sessieleeftijd), elk met een harde bovengrens.
-- Codes: OK, INVOER, INSTELLING, KLOK, DIENST, SESSIE_ONBEKEND, ONVERWACHT_AANTAL, SESSIE_NIET_GELDIG, SESSIE_TE_OUD,
-- C_ONTBREEKT, ONVERWACHT. comm en de sessie-hash leidt de procedure zelf af; een aanroeper kan geen comm opgeven.
CREATE DEFINER = 'prismid_def'@'localhost' PROCEDURE prismid.brug_uitgifte(
    IN p_sessie_id VARCHAR(64), IN p_token_hash VARCHAR(64) CHARACTER SET ascii, IN p_service_id VARCHAR(64),
    IN p_nu BIGINT, IN p_ttl_ms BIGINT, IN p_max_leeftijd_ms BIGINT)
  SQL SECURITY DEFINER MODIFIES SQL DATA
BEGIN
  DECLARE v_db_nu BIGINT;
  DECLARE v_aantal INT DEFAULT 0;
  DECLARE v_dienst INT DEFAULT 0;
  DECLARE v_status VARCHAR(16);
  DECLARE v_comm VARCHAR(128);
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
    -- De klok van B mag hooguit 30 s van de databaseklok afwijken: zo kan een aanroeper geen token maken dat verder
    -- dan 30 s + TTL in de toekomst verloopt, en geen oude sessie jong laten lijken.
    IF ABS(p_nu - v_db_nu) > 30000 THEN
      SET v_code = 'KLOK'; LEAVE stap;
    END IF;
    SELECT COUNT(*) INTO v_dienst FROM prismid.services
     WHERE service_id = p_service_id AND ingetrokken IS NULL;
    IF v_dienst <> 1 THEN
      SET v_code = 'DIENST'; LEAVE stap;
    END IF;
    -- Lezen van A zoals v3c_lees_sessie: dezelfde join, dezelfde kolommen, niet-lockend.
    SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
    START TRANSACTION READ ONLY;
    SELECT COUNT(*) INTO v_aantal
      FROM pp_test_a.sessions s
      LEFT JOIN pp_test_a.credentials c ON c.commitment = s.comm
     WHERE s.sessie_id = p_sessie_id;
    IF v_aantal = 1 THEN
      SELECT s.status, s.comm, s.aangemaakt, c.poseidon_c INTO v_status, v_comm, v_aangemaakt, v_c
        FROM pp_test_a.sessions s
        LEFT JOIN pp_test_a.credentials c ON c.commitment = s.comm
       WHERE s.sessie_id = p_sessie_id;
    END IF;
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
    -- Vervangen: het bestaande token van deze comm weg en het nieuwe erin, in één transactie.
    -- sessie_hash = SHA2 van de invoer (zelfde bytes als sha256hex(sessieId) in v2), niet van de opgeslagen kolom.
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

-- brug_opruimen: verwijdert rijen met verloopt <= grens. grens = LEAST(p_nu, databaseklok + 30 s) - GREATEST(p_marge, 60 s).
-- Gevolg: ook met een willekeurige p_nu en marge 0 verdwijnt alleen een rij die volgens de databaseklok al meer dan
-- 30 s verlopen is; een open token kan een aanroeper met alleen de B-gegevens zo niet wissen.
CREATE DEFINER = 'prismid_def'@'localhost' PROCEDURE prismid.brug_opruimen(IN p_nu BIGINT, IN p_marge_ms BIGINT)
  SQL SECURITY DEFINER MODIFIES SQL DATA
BEGIN
  DECLARE v_db_nu BIGINT;
  DECLARE v_grens BIGINT;
  DECLARE v_weg INT DEFAULT 0;
  DECLARE EXIT HANDLER FOR SQLEXCEPTION
  BEGIN
    ROLLBACK;
    RESIGNAL;
  END;
  COMMIT;
  SET v_db_nu = CAST(ROUND(UNIX_TIMESTAMP(NOW(3)) * 1000) AS SIGNED);
  SET v_grens = LEAST(COALESCE(p_nu, v_db_nu), v_db_nu + 30000) - GREATEST(COALESCE(p_marge_ms, 0), 60000);
  DELETE FROM prismid.bridge_tokens WHERE verloopt <= v_grens;
  SET v_weg = ROW_COUNT();
  COMMIT;
  SELECT v_weg AS verwijderd;
END//

DELIMITER ;
