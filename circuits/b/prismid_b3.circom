pragma circom 2.0.0;

/*
 * prismid_b3.circom - PrismID B stap 3
 *
 * Bewijst in EEN bewijs, met dezelfde privé W in beide beperkingen:
 *   (1) Poseidon_tag0(W, N1) === C       legacy-variant, gelijk aan A (w_verificatie.circom)
 *   (2) Poseidon_tag3(W, challenge) === S  PoseidonEx(2,1) met initialState = 3 (besluit)
 * Privé: W, N1. Publiek: C, challenge, S.
 * Geen P, geen attribuut, geen tik. Geen bereikcontrole op W en N1 (zelfde beperking als A).
 * Het A-circuit blijft onaangeroerd.
 */

include "../node_modules/circomlib/circuits/poseidon.circom";

template PrismIdB3() {
    signal input W;          // privé: PRF-uitkomst als veldelement (253-bit)
    signal input N1;         // privé: tagId als veldelement (253-bit)
    signal input C;          // publiek: poseidon_c van het A-account
    signal input challenge;  // publiek: B-challenge als veldelement (253-bit)
    signal input S;          // publiek: sessiebinding met tag 3

    component hC = Poseidon(2);          // = PoseidonEx(2,1) met initialState 0 (tag 0)
    hC.inputs[0] <== W;
    hC.inputs[1] <== N1;
    hC.out === C;

    component hS = PoseidonEx(2, 1);
    hS.initialState <== 3;               // tag 3: domeinlabel van S
    hS.inputs[0] <== W;
    hS.inputs[1] <== challenge;
    hS.out[0] === S;
}

component main {public [C, challenge, S]} = PrismIdB3();
