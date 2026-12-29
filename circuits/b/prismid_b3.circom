pragma circom 2.0.0;

/*
 * prismid_b3.circom - PrismID B step 3
 *
 * Proves in ONE proof, with the same private W in both constraints:
 *   (1) Poseidon_tag0(W, N1) === C       legacy variant, same as A (w_verificatie.circom)
 *   (2) Poseidon_tag3(W, challenge) === S  PoseidonEx(2,1) with initialState = 3 (decision)
 * Private: W, N1. Public: C, challenge, S.
 * No P, no attribute, no tap. No range check on W and N1 (same limitation as A).
 * The A circuit remains untouched.
 */

include "../node_modules/circomlib/circuits/poseidon.circom";

template PrismIdB3() {
    signal input W;          // private: PRF result as a field element (253-bit)
    signal input N1;         // private: tagId as a field element (253-bit)
    signal input C;          // public: poseidon_c of the A account
    signal input challenge;  // public: B challenge as a field element (253-bit)
    signal input S;          // public: session binding with tag 3

    component hC = Poseidon(2);          // = PoseidonEx(2,1) with initialState 0 (tag 0)
    hC.inputs[0] <== W;
    hC.inputs[1] <== N1;
    hC.out === C;

    component hS = PoseidonEx(2, 1);
    hS.initialState <== 3;               // tag 3: domain label of S
    hS.inputs[0] <== W;
    hS.inputs[1] <== challenge;
    hS.out[0] === S;
}

component main {public [C, challenge, S]} = PrismIdB3();
