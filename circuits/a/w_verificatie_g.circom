pragma circom 2.0.0;

/*
 * w_verificatie_g.circom
 * PrismPass — ZKP Proof-of-Knowledge-of-W Circuit, G-tagged variant
 * I. Smid-Woelders
 *
 * Proves: the prover knows a W that, together with the publicly known N_G,
 * yields the EKey precursor G — without revealing W itself.
 *
 * Analogous to w_verificatie.circom (C path, DOMAIN_TAG_LEGACY/C), but with
 * PoseidonEx(2,1) instantiated directly and initialState=2
 * (DOMAIN_TAG_G, settled and not reopened).
 * No second
 * permutation call — squeeze-B classification remains intact.
 *
 * N_G = HKDF-SHA256(client_random, server_random, "PrismPass-N_G-v1"),
 * composed on the client side, 253-bit truncation (Model C, N_G formula,
 * unchanged, not reopened here).
 *
 * X signal (4D investigation): server_random itself, rewritten as a
 * field element — the same role as N2 for C. Reason: the existing server-side
 * ownership check (/api/zkp/verifieer-login in a-server/index.mjs) converts a
 * public signal to hex and looks it up among the raw nonces of the session.
 * N_G is an HKDF-derived value, so NOT a raw nonce — and can therefore
 * never pass that comparison itself. X therefore carries the raw
 * nonce value, so that the separate G endpoint (/api/zkp/verifieer-g)
 * can reuse the same ownership check mechanism.
 *
 * Quadratic constraint (xBinding <== X * X), same role as for N2: X does not
 * go into the Poseidon hash. Corrected on 29 December 2026: this is an extra
 * safeguard, not the only binding. Measured in the same way as for N2, see
 * the explanation in w_verificatie.circom.
 *
 * The server receives:
 *   - N_G (public, session-fresh, goes into the Poseidon hash)
 *   - G   (public, stored/derived EKey precursor)
 *   - X   (public, server_random as a field element — session binding, does NOT
 *          go into the Poseidon hash)
 *
 * The server NEVER receives:
 *   - W itself (private input, the PRF source value)
 */

include "node_modules/circomlib/circuits/poseidon.circom";

template WVerificatieG() {

    // ── Private input (never leaves the device) ───────────────────────
    signal input W;    // PRF-derived source value, 253-bit field element

    // ── Public inputs (the server may know these) ─────────────────────
    signal input N_G;  // HKDF(client_random, server_random) — session-fresh
    signal input G;    // Poseidon_tag2(W, N_G)
    signal input X;    // server_random as a field element — session binding, not in Poseidon

    // ── Constraint: G = Poseidon with initialState=2 (DOMAIN_TAG_G) ───
    component hasher = PoseidonEx(2, 1);
    hasher.initialState <== 2;
    hasher.inputs[0] <== W;
    hasher.inputs[1] <== N_G;
    hasher.out[0] === G;

    // ── Constraint: X binding (quadratic, cannot be optimized away
    // to a simple alias — see explanation at the top) ─────────────────
    signal xBinding;
    xBinding <== X * X;
}

component main {public [N_G, G, X]} = WVerificatieG();
