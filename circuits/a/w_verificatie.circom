pragma circom 2.0.0;

/*
 * w_verificatie.circom
 * PrismPass — ZKP Proof-of-Knowledge-of-W Circuit
 * I. Smid-Woelders
 *
 * Proves: the prover knows a W that, together with the publicly known N1,
 * yields the stored commitment C — without revealing W itself.
 *
 * Follow-up to the registration extension (C = Poseidon(W, N1), stored in
 * credentials.poseidon_c) — this circuit is the verification step that
 * builds on it. Same Poseidon(2) setup as the proven KeuzeCommitment
 * circuit (not included in this repository).
 *
 * The server receives:
 *   - N1 (public, tagId — permanent per account, no secrecy requirement)
 *   - C  (public, stored commitment from the registration)
 *   - N2 (public, session nonce — solely to bind this proof to
 *         the current session; does NOT go into the Poseidon hash)
 *
 * The server NEVER receives:
 *   - W itself (private input, the PRF source value)
 *
 * No category-like output needed as in KeuzeCommitment — valid or
 * invalid follows from the Poseidon constraint plus the N2 pass-through
 * constraint below.
 *
 * N2 binding: a quadratic constraint (n2Binding <== N2 * N2) puts N2 in a
 * real R1CS row, without including N2 in the Poseidon hash. circom's
 * optimizer removes a simple linear pass-through (n2Binding <== N2)
 * completely, so that form would add nothing to the circuit.
 * Corrected on 29 December 2026: an earlier version of this comment said
 * that a proof is bound to N2 only because of this constraint. That was
 * too strong. The setup in snarkjs 0.7.6 adds its own row for every public
 * input (zkey_new.js). Measured: without this constraint, and also with the
 * linear form, a proof made with one N2 was still rejected for five other
 * values of N2. The constraint stays as an extra safeguard; it does no
 * harm.
 * In addition, the server enforces that N2 is used only once (existing
 * code, outside this circuit).
 *
 */

// Poseidon hash function (circomlib)
include "node_modules/circomlib/circuits/poseidon.circom";

template WVerificatie() {

    // ── Private input (never leaves the device) ───────────────────────
    signal input W;    // PRF-derived source value, 253-bit field element

    // ── Public inputs (the server may know these) ─────────────────────
    signal input N1;   // tagId — permanent per account, public
    signal input C;    // Poseidon(W, N1) — stored at registration
    signal input N2;   // session nonce — proof binding only, not in Poseidon


    // ── Constraint: C = Poseidon(W, N1) ───────────────────────────────
    component hasher = Poseidon(2);
    hasher.inputs[0] <== W;
    hasher.inputs[1] <== N1;
    hasher.out === C;

    // ── Constraint: N2 binding (no Poseidon; quadratic, cannot be
    // optimized away to a simple alias — see explanation at the top) ──
    signal n2Binding;
    n2Binding <== N2 * N2;
}

component main {public [N1, C, N2]} = WVerificatie();
