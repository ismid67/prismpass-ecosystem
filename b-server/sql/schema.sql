-- PrismPass B (PrismID): database structure and procedures (no data).
-- Taken from the live database with mysqldump --no-data --routines on 24 December 2026.
-- The DEFINER clause is kept: on the live server all five procedures run as prismid_def@localhost
-- (information_schema.ROUTINES, 24 December 2026: SECURITY_TYPE = DEFINER for all five).
-- This is what keeps server B away from the database of A: account prismid_b has no rights there
-- and reaches it only through these procedures. SQL SECURITY DEFINER is written out in full here;
-- it is MySQL's default and the only addition to the live definitions.
--
-- Load into an empty database named prismid (utf8mb4, utf8mb4_0900_ai_ci).
-- The procedures read from the database of server A, which must be named prismpass_prod.
-- Create the accounts of grants.sql before loading this file, and load it as an account that may
-- set a definer (SET_USER_ID or SUPER); prismid_def itself may not create routines.
-- Loading this file has not been tested.

SET NAMES utf8mb4 COLLATE utf8mb4_0900_ai_ci;
SET sql_mode = 'ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION';

CREATE TABLE `services` (
  `service_id` varchar(64) NOT NULL,
  `public_key` text NOT NULL,
  `aangemaakt` bigint NOT NULL,
  `ingetrokken` bigint DEFAULT NULL,
  PRIMARY KEY (`service_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `bridge_tokens` (
  `token_hash` char(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  `comm` varchar(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  `sessie_hash` char(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  `service_id` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci NOT NULL,
  `challenge_hash` char(64) CHARACTER SET ascii COLLATE ascii_bin DEFAULT NULL,
  `verloopt` bigint NOT NULL,
  `gebruikt_op` bigint DEFAULT NULL,
  `geslaagd_op` bigint DEFAULT NULL,
  PRIMARY KEY (`token_hash`),
  UNIQUE KEY `uq_bridge_comm` (`comm`),
  KEY `idx_bridge_verloopt` (`verloopt`),
  KEY `fk_bridge_service` (`service_id`),
  CONSTRAINT `fk_bridge_service` FOREIGN KEY (`service_id`) REFERENCES `services` (`service_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `brug_schrijfslot` (
  `id` tinyint unsigned NOT NULL,
  PRIMARY KEY (`id`),
  CONSTRAINT `ck_brug_schrijfslot_een` CHECK ((`id` = 1))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `challenges` (
  `challenge_hash` char(64) NOT NULL,
  `service_id` varchar(64) NOT NULL,
  `verloopt` bigint NOT NULL,
  PRIMARY KEY (`challenge_hash`),
  KEY `idx_verloopt` (`verloopt`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Required row: the procedures lock it before writing.
INSERT INTO `brug_schrijfslot` (`id`) VALUES (1);

DELIMITER ;;
CREATE DEFINER = 'prismid_def'@'localhost' PROCEDURE `brug_lees_begin`(
    IN p_comm VARCHAR(128) CHARACTER SET ascii, IN p_token VARCHAR(64) CHARACTER SET ascii, IN p_nu BIGINT)
    READS SQL DATA
    SQL SECURITY DEFINER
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
    FROM prismpass_prod.credentials c
    LEFT JOIN prismpass_prod.sessions s ON s.comm = c.commitment
   WHERE c.commitment = p_comm AND BINARY c.commitment = BINARY p_comm
     AND EXISTS (SELECT 1 FROM prismid.bridge_tokens t
                  WHERE t.token_hash = SHA2(p_token, 256) AND t.comm = p_comm
                    AND t.gebruikt_op IS NULL AND t.verloopt > p_nu);
  COMMIT;
END ;;

CREATE DEFINER = 'prismid_def'@'localhost' PROCEDURE `brug_lees_complete`(
    IN p_comm VARCHAR(128) CHARACTER SET ascii, IN p_token VARCHAR(64) CHARACTER SET ascii, IN p_nu BIGINT)
    READS SQL DATA
    SQL SECURITY DEFINER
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
    FROM prismpass_prod.credentials c
    LEFT JOIN prismpass_prod.sessions s ON s.comm = c.commitment
   WHERE c.commitment = p_comm AND BINARY c.commitment = BINARY p_comm
     AND EXISTS (SELECT 1 FROM prismid.bridge_tokens t
                  WHERE t.token_hash = SHA2(p_token, 256) AND t.comm = p_comm
                    AND t.gebruikt_op = p_nu);
  COMMIT;
END ;;

CREATE DEFINER = 'prismid_def'@'localhost' PROCEDURE `brug_opruimen`(IN p_nu BIGINT, IN p_marge_ms BIGINT)
    MODIFIES SQL DATA
    SQL SECURITY DEFINER
BEGIN
  DECLARE v_db_nu BIGINT;
  DECLARE v_grens BIGINT;
  DECLARE v_weg INT DEFAULT 0;
  DECLARE v_slot TINYINT UNSIGNED DEFAULT NULL;
  DECLARE EXIT HANDLER FOR SQLEXCEPTION
  BEGIN
    ROLLBACK;
    RESIGNAL;
  END;
  COMMIT;
  SET v_db_nu = CAST(ROUND(UNIX_TIMESTAMP(NOW(3)) * 1000) AS SIGNED);
  SET v_grens = LEAST(COALESCE(p_nu, v_db_nu), v_db_nu + 30000) - GREATEST(COALESCE(p_marge_ms, 0), 60000);

  SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
  START TRANSACTION;
  SELECT id INTO v_slot FROM prismid.brug_schrijfslot WHERE id = 1 FOR UPDATE;
  IF v_slot IS NULL THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'SCHRIJFSLOT_ONTBREEKT';
  END IF;
  DELETE FROM prismid.bridge_tokens WHERE verloopt <= v_grens;
  SET v_weg = ROW_COUNT();
  COMMIT;
  SELECT v_weg AS verwijderd;
END ;;

CREATE DEFINER = 'prismid_def'@'localhost' PROCEDURE `brug_uitgifte`(
    IN p_sessie_id VARCHAR(64) CHARACTER SET ascii, IN p_token_hash VARCHAR(64) CHARACTER SET ascii, IN p_service_id VARCHAR(64),
    IN p_nu BIGINT, IN p_ttl_ms BIGINT, IN p_max_leeftijd_ms BIGINT)
    MODIFIES SQL DATA
    SQL SECURITY DEFINER
BEGIN
  DECLARE v_db_nu BIGINT;
  DECLARE v_aantal INT DEFAULT 0;
  DECLARE v_dienst INT DEFAULT 0;
  DECLARE v_status VARCHAR(16);
  DECLARE v_comm VARCHAR(128) CHARACTER SET ascii;
  DECLARE v_aangemaakt BIGINT;
  DECLARE v_c VARCHAR(80);
  DECLARE v_slot TINYINT UNSIGNED DEFAULT NULL;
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
    IF p_ttl_ms < 1 OR p_ttl_ms > 600000 OR p_max_leeftijd_ms < 1 OR p_max_leeftijd_ms > 86400000 THEN
      SET v_code = 'INSTELLING'; LEAVE stap;
    END IF;
    IF ABS(p_nu - v_db_nu) > 30000 THEN
      SET v_code = 'KLOK'; LEAVE stap;
    END IF;
    SELECT COUNT(*) INTO v_dienst FROM prismid.services
     WHERE service_id = p_service_id AND ingetrokken IS NULL;
    IF v_dienst <> 1 THEN
      SET v_code = 'DIENST'; LEAVE stap;
    END IF;

    SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
    START TRANSACTION READ ONLY;
    SELECT COUNT(*), MAX(x.status), MAX(x.comm), MAX(x.aangemaakt), MAX(x.poseidon_c)
      INTO v_aantal, v_status, v_comm, v_aangemaakt, v_c
      FROM (SELECT s.status, s.comm, s.aangemaakt, c.poseidon_c
              FROM prismpass_prod.sessions s
              LEFT JOIN prismpass_prod.credentials c ON c.commitment = s.comm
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
    IF v_aangemaakt IS NULL OR p_nu - v_aangemaakt < 0 OR p_nu - v_aangemaakt >= p_max_leeftijd_ms THEN
      SET v_code = 'SESSIE_TE_OUD'; LEAVE stap;
    END IF;
    IF v_c IS NULL OR NOT REGEXP_LIKE(v_c, '^[0-9]{1,77}$', 'c') THEN
      SET v_code = 'C_ONTBREEKT'; LEAVE stap;
    END IF;
    IF v_comm IS NULL OR v_comm = '' THEN
      SET v_code = 'ONVERWACHT'; LEAVE stap;
    END IF;

    SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
    START TRANSACTION;
    SELECT id INTO v_slot FROM prismid.brug_schrijfslot WHERE id = 1 FOR UPDATE;
    IF v_slot IS NULL THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'SCHRIJFSLOT_ONTBREEKT';
    END IF;
    DELETE FROM prismid.bridge_tokens WHERE comm = v_comm;
    INSERT INTO prismid.bridge_tokens (token_hash, comm, sessie_hash, service_id, challenge_hash, verloopt, gebruikt_op, geslaagd_op)
      VALUES (p_token_hash, v_comm, SHA2(p_sessie_id, 256), p_service_id, NULL, p_nu + p_ttl_ms, NULL, NULL);
    COMMIT;
    SET v_code = 'OK';
  END stap;
  SELECT v_code AS code;
END ;;

CREATE DEFINER = 'prismid_def'@'localhost' PROCEDURE `v3c_lees_sessie`(IN p_sessie_id VARCHAR(64))
    READS SQL DATA
    SQL SECURITY DEFINER
BEGIN
  DECLARE v_sleutel VARCHAR(64) CHARACTER SET latin1 DEFAULT NULL;
  DECLARE EXIT HANDLER FOR SQLEXCEPTION
  BEGIN
    ROLLBACK;
    RESIGNAL;
  END;
  IF p_sessie_id IS NOT NULL
     AND CONVERT(CONVERT(p_sessie_id USING latin1) USING utf8mb4) = p_sessie_id COLLATE utf8mb4_bin THEN
    SET v_sleutel = CONVERT(p_sessie_id USING latin1);
  END IF;
  COMMIT;
  SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
  START TRANSACTION READ ONLY;
  SELECT s.status, s.comm, s.aangemaakt, c.poseidon_c
    FROM prismpass_prod.sessions s
    LEFT JOIN prismpass_prod.credentials c ON c.commitment = s.comm
   WHERE s.sessie_id = v_sleutel
     AND CAST(s.sessie_id AS BINARY) = CAST(v_sleutel AS BINARY);
  COMMIT;
END ;;

DELIMITER ;
