-- B-brug v3 (C+): rechtenmigratie. Idempotent (REVOKE IF EXISTS, MySQL >= 8.0.30);
-- geen wachtwoorden, geen geheimen, geen gebruikers aanmaken of verwijderen.
-- Volgorde bij een bestaande v2-database: 02-leesvormen.sql, 02b-uitgifte-opruimen.sql, dit bestand.
-- Bij een nieuwe opzet: 01, 02, 02b, 03, dit bestand.
-- Dit bestand raakt geen A-tabel. Het A-schema heet in 02, 02b en 03 pp_test_a; in productie heeft
-- het een andere naam. Dat wordt hier niet aangepast.
-- Controle daarna: node tests/controleer-rechten.mjs. Die faalt bij elk recht buiten de verwachte set. Rechten op
-- database- of globaal niveau (die een tabel-REVOKE niet raakt) worden gemeld, niet ingetrokken.

-- 1. prismid_def, de definer van brug_uitgifte en brug_opruimen: schrijven in bridge_tokens, lezen van services.
--    Geen nieuwe grant op een A-tabel.
GRANT INSERT, DELETE ON prismid.bridge_tokens TO 'prismid_def'@'localhost';
GRANT SELECT ON prismid.services TO 'prismid_def'@'localhost';
--    02-leesvormen.sql maakt brug_lees_begin en brug_lees_complete opnieuw; DROP PROCEDURE neemt de EXECUTE-rechten
--    op die procedures mee. Hier komen de bestaande (v2, 03-rechten.sql) terug, zodat de stand gelijk blijft.
GRANT EXECUTE ON PROCEDURE prismid.brug_lees_begin    TO 'prismid_def'@'localhost';
GRANT EXECUTE ON PROCEDURE prismid.brug_lees_complete TO 'prismid_def'@'localhost';
--    MySQL 8 eist dat de definer van een SQL SECURITY DEFINER-procedure zelf EXECUTE op die procedure heeft (gemeten:
--    zonder dit geeft CALL fout 1370 "execute command denied to user 'prismid_def'"). Geen A-recht.
GRANT EXECUTE ON PROCEDURE prismid.brug_uitgifte      TO 'prismid_def'@'localhost';
GRANT EXECUTE ON PROCEDURE prismid.brug_opruimen      TO 'prismid_def'@'localhost';

-- 2. prismid_b: eerst alle tabelrechten en kolomrechten op prismid.bridge_tokens intrekken.
REVOKE IF EXISTS ALL PRIVILEGES ON prismid.bridge_tokens FROM 'prismid_b'@'localhost';
REVOKE IF EXISTS
  SELECT     (token_hash, comm, sessie_hash, service_id, challenge_hash, verloopt, gebruikt_op, geslaagd_op),
  INSERT     (token_hash, comm, sessie_hash, service_id, challenge_hash, verloopt, gebruikt_op, geslaagd_op),
  UPDATE     (token_hash, comm, sessie_hash, service_id, challenge_hash, verloopt, gebruikt_op, geslaagd_op),
  REFERENCES (token_hash, comm, sessie_hash, service_id, challenge_hash, verloopt, gebruikt_op, geslaagd_op)
  ON prismid.bridge_tokens FROM 'prismid_b'@'localhost';

-- 3. Daarna precies de C+-set. SELECT op de acht kolommen die de code leest (ook in WHERE); UPDATE alleen op de drie
--    kolommen die begin (challenge_hash), het verbruik (gebruikt_op) en het succes (geslaagd_op) schrijven.
--    Geen INSERT en geen DELETE: uitgifte en opruimen lopen via brug_uitgifte en brug_opruimen.
GRANT SELECT (token_hash, comm, sessie_hash, service_id, challenge_hash, verloopt, gebruikt_op, geslaagd_op)
  ON prismid.bridge_tokens TO 'prismid_b'@'localhost';
GRANT UPDATE (challenge_hash, gebruikt_op, geslaagd_op) ON prismid.bridge_tokens TO 'prismid_b'@'localhost';
GRANT SELECT ON prismid.services TO 'prismid_b'@'localhost';
GRANT EXECUTE ON PROCEDURE prismid.v3c_lees_sessie    TO 'prismid_b'@'localhost';
GRANT EXECUTE ON PROCEDURE prismid.brug_uitgifte      TO 'prismid_b'@'localhost';
GRANT EXECUTE ON PROCEDURE prismid.brug_opruimen      TO 'prismid_b'@'localhost';
GRANT EXECUTE ON PROCEDURE prismid.brug_lees_begin    TO 'prismid_b'@'localhost';
GRANT EXECUTE ON PROCEDURE prismid.brug_lees_complete TO 'prismid_b'@'localhost';
