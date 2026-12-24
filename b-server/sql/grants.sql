-- Database rights as they are on the live server (SHOW GRANTS, 24 December 2026).
-- Only the accounts used by the published code are listed. Create the accounts first;
-- passwords are not included. Loading this file has not been tested.

-- Server A. Known limitation: broader than A needs.
GRANT ALL PRIVILEGES ON `prismpass_prod`.* TO `prismpass_prod`@`localhost`;

-- Server B: no direct rights on the database of A.
GRANT SELECT (`challenge_hash`, `comm`, `gebruikt_op`, `geslaagd_op`, `service_id`, `sessie_hash`, `token_hash`, `verloopt`), UPDATE (`challenge_hash`, `gebruikt_op`, `geslaagd_op`) ON `prismid`.`bridge_tokens` TO `prismid_b`@`localhost`;
GRANT SELECT ON `prismid`.`services` TO `prismid_b`@`localhost`;
GRANT EXECUTE ON PROCEDURE `prismid`.`brug_lees_begin` TO `prismid_b`@`localhost`;
GRANT EXECUTE ON PROCEDURE `prismid`.`brug_lees_complete` TO `prismid_b`@`localhost`;
GRANT EXECUTE ON PROCEDURE `prismid`.`brug_opruimen` TO `prismid_b`@`localhost`;
GRANT EXECUTE ON PROCEDURE `prismid`.`brug_uitgifte` TO `prismid_b`@`localhost`;
GRANT EXECUTE ON PROCEDURE `prismid`.`v3c_lees_sessie` TO `prismid_b`@`localhost`;

-- Definer of the procedures (the DEFINER clause is in schema.sql; load schema.sql as an account that may set a definer).
GRANT SELECT (`comm`, `gebruikt_op`, `token_hash`, `verloopt`), INSERT, DELETE ON `prismid`.`bridge_tokens` TO `prismid_def`@`localhost`;
GRANT SELECT (`id`), UPDATE (`id`) ON `prismid`.`brug_schrijfslot` TO `prismid_def`@`localhost`;
GRANT SELECT ON `prismid`.`services` TO `prismid_def`@`localhost`;
GRANT SELECT (`commitment`, `credential_id`, `poseidon_c`, `public_key`, `tag_id`, `wprf_salt`) ON `prismpass_prod`.`credentials` TO `prismid_def`@`localhost`;
GRANT SELECT (`aangemaakt`, `comm`, `sessie_id`, `status`) ON `prismpass_prod`.`sessions` TO `prismid_def`@`localhost`;
GRANT EXECUTE ON PROCEDURE `prismid`.`brug_lees_begin` TO `prismid_def`@`localhost`;
GRANT EXECUTE ON PROCEDURE `prismid`.`brug_lees_complete` TO `prismid_def`@`localhost`;
GRANT EXECUTE ON PROCEDURE `prismid`.`brug_opruimen` TO `prismid_def`@`localhost`;
GRANT EXECUTE ON PROCEDURE `prismid`.`brug_uitgifte` TO `prismid_def`@`localhost`;
GRANT EXECUTE ON PROCEDURE `prismid`.`v3c_lees_sessie` TO `prismid_def`@`localhost`;
