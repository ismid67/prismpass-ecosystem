-- B-brug, stap 1.3: rechten. De gebruikers zelf (prismid_b, met een willekeurig
-- wachtwoord) worden buiten dit bestand aangemaakt; het wachtwoord komt nooit in dit bestand of in een log.
--
-- Nieuwe leesrechten van de definer op A (kolommen; bestaand: sessions(sessie_id, status, comm, aangemaakt) en
-- credentials(commitment, poseidon_c)).
GRANT SELECT (credential_id, public_key, wprf_salt, tag_id) ON pp_test_a.credentials TO 'prismid_def'@'localhost';
-- v2 (H3): de procedures lezen ook prismid.bridge_tokens; de definer krijgt alleen SELECT op de vier kolommen die ze toetsen.
GRANT SELECT (token_hash, comm, gebruikt_op, verloopt) ON prismid.bridge_tokens TO 'prismid_def'@'localhost';
GRANT EXECUTE ON PROCEDURE prismid.brug_lees_begin    TO 'prismid_def'@'localhost';
GRANT EXECUTE ON PROCEDURE prismid.brug_lees_complete TO 'prismid_def'@'localhost';
-- v3 (C+): de definer van brug_uitgifte en brug_opruimen schrijft in prismid.bridge_tokens en leest prismid.services.
-- Geen nieuwe grant op een A-tabel.
GRANT INSERT, DELETE ON prismid.bridge_tokens TO 'prismid_def'@'localhost';
GRANT SELECT ON prismid.services TO 'prismid_def'@'localhost';
-- De definer heeft EXECUTE op zijn eigen procedures nodig (MySQL 8; zonder: fout 1370).
GRANT EXECUTE ON PROCEDURE prismid.brug_uitgifte      TO 'prismid_def'@'localhost';
GRANT EXECUTE ON PROCEDURE prismid.brug_opruimen      TO 'prismid_def'@'localhost';

-- prismid_b: EXECUTE op de leesvormen en (v3) op uitgifte en opruimen, lezen van prismid.services.
-- Geen enkel direct recht op A-tabellen (met een directe SELECT kon B A-rijen vergrendelen met FOR SHARE).
-- v3 (C+): de rechten van prismid_b op prismid.bridge_tokens staan alleen in 05-v3-migratie.sql (intrekken, dan precies
-- de C+-set); een nieuwe opzet draait 01, 02, 02b, 03 en daarna 05.
GRANT EXECUTE ON PROCEDURE prismid.v3c_lees_sessie    TO 'prismid_b'@'localhost';
GRANT EXECUTE ON PROCEDURE prismid.brug_lees_begin    TO 'prismid_b'@'localhost';
GRANT EXECUTE ON PROCEDURE prismid.brug_lees_complete TO 'prismid_b'@'localhost';
GRANT EXECUTE ON PROCEDURE prismid.brug_uitgifte      TO 'prismid_b'@'localhost';
GRANT EXECUTE ON PROCEDURE prismid.brug_opruimen      TO 'prismid_b'@'localhost';
GRANT SELECT ON prismid.services TO 'prismid_b'@'localhost';
