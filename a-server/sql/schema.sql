-- PrismPass A: database structure (no data).
-- Taken from the live database with mysqldump --no-data on 24 December 2026.
-- Only the tables used by the published code are included; column comments are removed.
-- Create an empty database first, set DB_NAME to it, then load this file into it.
-- Server B expects this database to be named prismpass_prod.

CREATE TABLE `credentials` (
  `commitment` varchar(64) NOT NULL,
  `credential_id` text NOT NULL,
  `public_key` text NOT NULL,
  `counter` int DEFAULT '0',
  `aangemaakt` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `tag_id` varchar(64) DEFAULT NULL,
  `nfc_uid` char(14) DEFAULT NULL,
  `nfc_last_counter` mediumint unsigned DEFAULT NULL,
  `poseidon_c` varchar(80) DEFAULT NULL,
  `account_tag` varchar(64) DEFAULT NULL,
  `vrijgegeven` tinyint(1) NOT NULL DEFAULT '0',
  `prf_capable` tinyint(1) DEFAULT NULL,
  `wprf_salt` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`commitment`),
  UNIQUE KEY `idx_tag_id` (`tag_id`),
  UNIQUE KEY `uq_nfc_uid` (`nfc_uid`)
) ENGINE=InnoDB DEFAULT CHARSET=latin1;

CREATE TABLE `sessions` (
  `sessie_id` varchar(32) NOT NULL,
  `status` varchar(16) NOT NULL DEFAULT 'pending',
  `comm` varchar(128) NOT NULL,
  `verificatie_poort` varchar(16) DEFAULT NULL,
  `prf_poort` varchar(16) DEFAULT NULL,
  `aangemaakt` bigint NOT NULL,
  `eco_token` varchar(64) DEFAULT NULL,
  `notificatie_token` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`sessie_id`),
  UNIQUE KEY `idx_comm` (`comm`),
  KEY `idx_eco_token` (`eco_token`)
) ENGINE=InnoDB DEFAULT CHARSET=latin1;

CREATE TABLE `nonces` (
  `nonce_waarde` varchar(32) NOT NULL,
  `doel` varchar(24) NOT NULL,
  `expires` bigint NOT NULL,
  `sessie_id` varchar(32) DEFAULT NULL,
  `stapup_token` varchar(32) DEFAULT NULL,
  `koppel_token` varchar(6) DEFAULT NULL,
  `comm_b` varchar(128) DEFAULT NULL,
  `dienst_domein` varchar(255) DEFAULT NULL,
  `externe_referentie` varchar(255) DEFAULT NULL,
  `redirect_url` text,
  `code` varchar(6) DEFAULT NULL,
  `code_expires` bigint DEFAULT NULL,
  `code_gebruikt` tinyint(1) NOT NULL DEFAULT '0',
  `referentie_opgehaald` tinyint(1) NOT NULL DEFAULT '0',
  `bevestigd` tinyint(1) NOT NULL DEFAULT '0',
  `zkp_geconsumeerd` tinyint(1) NOT NULL DEFAULT '0',
  `zkp_geconsumeerd_g` tinyint(1) NOT NULL DEFAULT '0',
  `aangemaakt` bigint NOT NULL,
  PRIMARY KEY (`nonce_waarde`),
  KEY `idx_sessie_id` (`sessie_id`)
) ENGINE=InnoDB DEFAULT CHARSET=latin1;

CREATE TABLE `nfc_tag_claim` (
  `uid_ref` binary(32) NOT NULL,
  `hoogste_counter` int unsigned DEFAULT NULL,
  `status` enum('vrij','gereserveerd','gebonden') COLLATE ascii_bin NOT NULL DEFAULT 'vrij',
  `stroom` enum('inschrijving') COLLATE ascii_bin DEFAULT NULL,
  `binding_hash` binary(32) DEFAULT NULL,
  `baseline_counter` int unsigned DEFAULT NULL,
  `comm` char(16) COLLATE ascii_bin DEFAULT NULL,
  `gereserveerd_ms` bigint DEFAULT NULL,
  `verloopt_ms` bigint DEFAULT NULL,
  PRIMARY KEY (`uid_ref`),
  KEY `idx_binding` (`binding_hash`),
  KEY `idx_sweep` (`status`,`verloopt_ms`)
) ENGINE=InnoDB DEFAULT CHARSET=ascii COLLATE=ascii_bin;

CREATE TABLE `padregistratie_login` (
  `nonce_ref` char(32) COLLATE ascii_bin NOT NULL,
  `poging` tinyint unsigned NOT NULL,
  `pad` enum('SUN','CAS') COLLATE ascii_bin NOT NULL,
  `uitkomst` varchar(32) COLLATE ascii_bin NOT NULL,
  `dag` date NOT NULL,
  PRIMARY KEY (`nonce_ref`,`poging`)
) ENGINE=InnoDB DEFAULT CHARSET=ascii COLLATE=ascii_bin;
