-- B-brug, stap 1.2: leesvormen op A als procedures, in dezelfde stijl als v3c_lees_sessie
-- (2c-ddl-v3c.sql): DEFINER prismid_def, SQL SECURITY DEFINER, READS SQL DATA, COMMIT aan het begin, eigen
-- READ ONLY-transactie met READ COMMITTED (niet-lockende reads), EXIT HANDLER die terugdraait en de fout doorgeeft.
-- Uitgifte gebruikt de BESTAANDE v3c_lees_sessie ongewijzigd (per sessie_id: status, comm, aangemaakt, poseidon_c).
-- Hieronder twee vormen per comm, elk met alleen wat die stap nodig heeft.
-- v2 (H3): ze leveren alleen een rij als er bij die comm een passend token is in prismid.bridge_tokens:
--   brug_lees_begin:    een OPEN token (gebruikt_op IS NULL, verloopt > p_nu);
--   brug_lees_complete: de rij die dit verzoek net verbruikte (gebruikt_op = p_nu).
-- De tijd p_nu komt van de applicatieklok (ms), niet van de database. Zonder passend token: nul rijen.
-- v3 (C+): beide nemen het RUWE token (p_token) en hashen het hier met SHA2(p_token, 256): dezelfde bytes
-- (ASCII = UTF-8 voor base64url) en dezelfde codering (kleine hex) als sha256hex() in brug.mjs. Wie alleen de
-- token_hash uit prismid.bridge_tokens kan lezen, opent de poort zo niet meer.
-- Het A-schema heet in deze bestanden pp_test_a; in productie heeft het een andere naam.
DROP PROCEDURE IF EXISTS prismid.brug_lees_begin;
DROP PROCEDURE IF EXISTS prismid.brug_lees_complete;
DELIMITER //

-- B-begin: sessie nog geldig (status, aangemaakt, hash van sessie_id) en wat de ceremonie en het bewijs vooraf
-- nodig hebben (credential_id voor allowCredentials, wprf_salt voor de PRF, tag_id = N1). Geen public_key, geen poseidon_c.
CREATE DEFINER = 'prismid_def'@'localhost' PROCEDURE prismid.brug_lees_begin(
    IN p_comm VARCHAR(128), IN p_token VARCHAR(64) CHARACTER SET ascii, IN p_nu BIGINT)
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
   WHERE c.commitment = p_comm
     AND EXISTS (SELECT 1 FROM prismid.bridge_tokens t
                  WHERE t.token_hash = SHA2(p_token, 256) AND t.comm = p_comm
                    AND t.gebruikt_op IS NULL AND t.verloopt > p_nu);
  COMMIT;
END//

-- B-complete: sessie nog geldig en wat de verificatie nodig heeft (credential_id en public_key voor de assertie,
-- poseidon_c voor het bewijs). Geen wprf_salt, geen tag_id, geen counter (de teller wordt in de PoC niet afgedwongen).
-- Ook gebruikt voor de tweede lezing vlak voor het succes (H2): gebruikt_op = p_nu blijft dan staan.
CREATE DEFINER = 'prismid_def'@'localhost' PROCEDURE prismid.brug_lees_complete(
    IN p_comm VARCHAR(128), IN p_token VARCHAR(64) CHARACTER SET ascii, IN p_nu BIGINT)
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
   WHERE c.commitment = p_comm
     AND EXISTS (SELECT 1 FROM prismid.bridge_tokens t
                  WHERE t.token_hash = SHA2(p_token, 256) AND t.comm = p_comm
                    AND t.gebruikt_op = p_nu);
  COMMIT;
END//

DELIMITER ;
