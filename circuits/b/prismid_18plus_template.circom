pragma circom 2.0.0;

/*
 * prismid_18plus_template.circom - PrismID 18+
 *
 * Eén bewijs, met dezelfde privé W in alle delen:
 *   (1) Poseidon_tag0(W, N1) === C                         zoals A en prismid_b3
 *   (2) PoseidonEx(2,1) initialState 3 over (W, challenge) === S   zoals prismid_b3
 *   (3) blad = PoseidonEx(3,1) initialState 6 over (C, geboortejaar, code), met C uit (1)
 *       binnenknoop = PoseidonEx(2,1) initialState 7 over (links, rechts)
 *   (4) Merkle-pad van vaste lengte DIEPTE, richting[i] in {0,1}, eindigt in root_van_merkle
 *   (5) bereik: huidig_jaar 12 bit, drempel 8 bit, geboortejaar 12 bit,
 *       1900 <= geboortejaar <= huidig_jaar, drempel >= 1
 *   (6) huidig_jaar - geboortejaar >= drempel
 * Privé: W, N1, geboortejaar, code, pad[DIEPTE], richting[DIEPTE].
 * Publiek (declaratievolgorde = volgorde publicSignals): C, challenge, S, root_van_merkle, huidig_jaar, drempel.
 * Gesimuleerde uitgever (A1, lijst niet ondertekend). Geen P, geen uitgever-P, geen tik.
 * Geen bereikcontrole op W, N1 en code (zoals A). A-circuit en prismid_b3 blijven onaangeroerd.
 */

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/bitify.circom";
include "../node_modules/circomlib/circuits/comparators.circom";

template PrismId18Plus(DIEPTE) {
    // privé
    signal input W;
    signal input N1;
    signal input geboortejaar;
    signal input code;
    signal input pad[DIEPTE];
    signal input richting[DIEPTE];
    // publiek (in deze volgorde gedeclareerd)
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

    // (2) S = PoseidonEx(2,1) met initialState 3 over (W, challenge); dezelfde W
    component hS = PoseidonEx(2, 1);
    hS.initialState <== 3;
    hS.inputs[0] <== W;
    hS.inputs[1] <== challenge;
    hS.out[0] === S;

    // (5) vaste bitbreedtes, zodat de vergelijkingen hieronder niet kunnen overlopen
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

    // (6) huidig_jaar - geboortejaar >= drempel; verschil ligt door (5) in [0, 4095]
    component leeftijd = GreaterEqThan(12);
    leeftijd.in[0] <== huidig_jaar - geboortejaar;
    leeftijd.in[1] <== drempel;
    leeftijd.out === 1;

    // (3) blad met eigen domein (initialState 6); C is de C uit (1)
    component hBlad = PoseidonEx(3, 1);
    hBlad.initialState <== 6;
    hBlad.inputs[0] <== hC.out;
    hBlad.inputs[1] <== geboortejaar;
    hBlad.inputs[2] <== code;

    // (4) Merkle-pad naar de Root van Merkle; binnenknopen met initialState 7
    signal knoop[DIEPTE + 1];
    signal links[DIEPTE];
    signal rechts[DIEPTE];
    component hKnoop[DIEPTE];
    knoop[0] <== hBlad.out[0];
    for (var i = 0; i < DIEPTE; i++) {
        richting[i] * (richting[i] - 1) === 0;                       // 0 of 1
        // richting 0: huidige knoop links, buur rechts; richting 1: omgekeerd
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
