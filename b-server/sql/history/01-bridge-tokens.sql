-- B-brug, stap 1.1: tabel prismid.bridge_tokens.
-- Ontwerp uit behoefte (ontwerp, Deel 2.1). Alleen hashes, nooit het token of het sessie-id zelf.
-- Weggelaten t.o.v. het voorstel: `doel` (er is één doel) en `aangemaakt` (niets leest hem; `verloopt` volstaat
-- voor TTL en opruiming). Geen `pogingen`-kolom: MAX_POGINGEN = 1 is één compare-and-swap op `gebruikt_op`.
-- v2: kolom geslaagd_op (H6). Bestaande database: zie 04-v2-migratie.sql.
-- Alle tijden in ms (Date.now()), zoals sessions.aangemaakt in A.
CREATE TABLE prismid.bridge_tokens (
  token_hash     CHAR(64)     CHARACTER SET ascii COLLATE ascii_bin NOT NULL,  -- sha256(token), hex
  comm           VARCHAR(128) CHARACTER SET latin1 COLLATE latin1_swedish_ci NOT NULL, -- zelfde type als sessions.comm (A)
  sessie_hash    CHAR(64)     CHARACTER SET ascii COLLATE ascii_bin NOT NULL,  -- sha256(sessie_id), hex
  service_id     VARCHAR(64)  CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci NOT NULL, -- = aud; zelfde type als services
  challenge_hash CHAR(64)     CHARACTER SET ascii COLLATE ascii_bin NULL,      -- sha256(challenge), gezet door B-begin
  verloopt       BIGINT       NOT NULL,                                         -- ms
  gebruikt_op    BIGINT       NULL,                                             -- ms; compare-and-swap
  geslaagd_op    BIGINT       NULL,                                             -- ms; v2 (H6): alleen gezet bij volledig succes
  PRIMARY KEY (token_hash),
  UNIQUE KEY uq_bridge_comm (comm),                                             -- één open token per account
  KEY idx_bridge_verloopt (verloopt),
  CONSTRAINT fk_bridge_service FOREIGN KEY (service_id) REFERENCES prismid.services (service_id)
) ENGINE=InnoDB;
