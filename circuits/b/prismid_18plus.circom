pragma circom 2.0.0;
// prismid_18plus.circom - Main circuit, tree depth 8 (256 places). See prismid_18plus_template.circom.
include "prismid_18plus_template.circom";
component main {public [C, challenge, S, root_van_merkle, huidig_jaar, drempel]} = PrismId18Plus(8);
