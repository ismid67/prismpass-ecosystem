-- B-brug v2: migratie van een bestaande v1-database. Volgorde: dit bestand, daarna
-- 02-leesvormen.sql (procedures opnieuw, nieuwe handtekening) en 03-rechten.sql (rechten opnieuw; idempotent).
-- H6: kolom geslaagd_op. Geen andere schemawijziging.
ALTER TABLE prismid.bridge_tokens ADD COLUMN geslaagd_op BIGINT NULL AFTER gebruikt_op;
-- H3: de procedures lezen nu ook prismid.bridge_tokens; de definer krijgt alleen SELECT op de vier kolommen die ze toetsen.
GRANT SELECT (token_hash, comm, gebruikt_op, verloopt) ON prismid.bridge_tokens TO 'prismid_def'@'localhost';
