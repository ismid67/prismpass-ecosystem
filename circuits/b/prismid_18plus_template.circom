pragma circom 2.0.0;

/*
 * prismid_18plus_template.circom - PrismID 18+
 *
 * One proof, with the same private W in all parts:
 *   (1) Poseidon_tag0(W, N1) === C                         like A and prismid_b3
 *   (2) PoseidonEx(2,1) initialState 3 over (W, challenge) === S   like prismid_b3
 *   (3) leaf = PoseidonEx(3,1) initialState 6 over (C, geboortejaar, code), with C from (1)
 *       inner node = PoseidonEx(2,1) initialState 7 over (links, rechts)
 *   (4) Merkle path of fixed length DIEPTE, richting[i] in {0,1}, ends in root_van_merkle
 *   (5) range: huidig_jaar 12 bit, drempel 8 bit, geboortejaar 12 bit,
 *       1900 <= geboortejaar <= huidig_jaar, drempel >= 1
 *   (6) huidig_jaar - geboortejaar >= drempel
 * Private: W, N1, geboortejaar, code, pad[DIEPTE], richting[DIEPTE].
 * Public (declaration order = order of publicSignals): C, challenge, S, root_van_merkle, huidig_jaar, drempel.
 * Simulated issuer (A1, list not signed). No P, no issuer P, no tap.
 * No range check on W, N1 and code (like A). A circuit and prismid_b3 remain untouched.
 */

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/bitify.circom";
include "../node_modules/circomlib/circuits/comparators.circom";

template PrismId18Plus(DIEPTE) {
    // private
    signal input W;
    signal input N1;
    signal input geboortejaar;
    signal input code;
    signal input pad[DIEPTE];
    signal input richting[DIEPTE];
    // public (declared in this order)
    signal input C;
    signal input challenge;
    signal input S;
    signal input root_van_merkle;
    signal input huidig_jaar;
    signal input drempel;

    // (1) C = Poseidon(W, N1), tag 0
    component hC = Poseidon(2);
    hC.inputs[0] <== W;
    hC.inputs[1] <== N1;
    hC.out === C;

    // (2) S = PoseidonEx(2,1) with initialState 3 over (W, challenge); the same W
    component hS = PoseidonEx(2, 1);
    hS.initialState <== 3;
    hS.inputs[0] <== W;
    hS.inputs[1] <== challenge;
    hS.out[0] === S;

    // (5) fixed bit widths, so that the comparisons below cannot overflow
    component bitsJaar = Num2Bits(12);
    bitsJaar.in <== huidig_jaar;
    component bitsDrempel = Num2Bits(8);
    bitsDrempel.in <== drempel;
    component bitsGeboorte = Num2Bits(12);
    bitsGeboorte.in <== geboortejaar;

    component ondergrens = GreaterEqThan(12);      // geboortejaar >= 1900
    ondergrens.in[0] <== geboortejaar;
    ondergrens.in[1] <== 1900;
    ondergrens.out === 1;

    component bovengrens = LessEqThan(12);         // geboortejaar <= huidig_jaar
    bovengrens.in[0] <== geboortejaar;
    bovengrens.in[1] <== huidig_jaar;
    bovengrens.out === 1;

    component drempelMin = GreaterEqThan(8);       // drempel >= 1
    drempelMin.in[0] <== drempel;
    drempelMin.in[1] <== 1;
    drempelMin.out === 1;

    // (6) huidig_jaar - geboortejaar >= drempel; because of (5) the difference lies in [0, 4095]
    component leeftijd = GreaterEqThan(12);
    leeftijd.in[0] <== huidig_jaar - geboortejaar;
    leeftijd.in[1] <== drempel;
    leeftijd.out === 1;

    // (3) leaf with its own domain (initialState 6); C is the C from (1)
    component hBlad = PoseidonEx(3, 1);
    hBlad.initialState <== 6;
    hBlad.inputs[0] <== hC.out;
    hBlad.inputs[1] <== geboortejaar;
    hBlad.inputs[2] <== code;

    // (4) Merkle path to the Merkle root; inner nodes with initialState 7
    signal knoop[DIEPTE + 1];
    signal links[DIEPTE];
    signal rechts[DIEPTE];
    component hKnoop[DIEPTE];
    knoop[0] <== hBlad.out[0];
    for (var i = 0; i < DIEPTE; i++) {
        richting[i] * (richting[i] - 1) === 0;                       // 0 or 1
        // richting 0: current node left, neighbour right; richting 1: the reverse
        links[i]  <== knoop[i] + richting[i] * (pad[i] - knoop[i]);
        rechts[i] <== pad[i] + knoop[i] - links[i];
        hKnoop[i] = PoseidonEx(2, 1);
        hKnoop[i].initialState <== 7;
        hKnoop[i].inputs[0] <== links[i];
        hKnoop[i].inputs[1] <== rechts[i];
        knoop[i + 1] <== hKnoop[i].out[0];
    }
    knoop[DIEPTE] === root_van_merkle;
}
