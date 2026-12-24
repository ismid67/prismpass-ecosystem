pragma circom 2.0.0;
// prismid_18plus.circom - Hoofdcircuit, boomdiepte 8 (256 plaatsen). Zie prismid_18plus_template.circom.
include "prismid_18plus_template.circom";
component main {public [C, challenge, S, root_van_merkle, huidig_jaar, drempel]} = PrismId18Plus(8);
