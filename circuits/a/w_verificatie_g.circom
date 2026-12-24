pragma circom 2.0.0;

/*
 * w_verificatie_g.circom
 * PrismPass — ZKP Bewijs-van-kennis-van-W Circuit, G-getagde variant
 * I. Smid-Woelders
 *
 * Bewijst: de opsteller kent een W die, samen met het publiek bekende N_G,
 * de EKey-precursor G oplevert — zonder W zelf te onthullen.
 *
 * Analoog aan w_verificatie.circom (C-pad, DOMAIN_TAG_LEGACY/C), maar met
 * PoseidonEx(2,1) rechtstreeks geïnstantieerd en initialState=2
 * (DOMAIN_TAG_G, vastgesteld en niet heropend).
 * Geen tweede
 * permutatie-aanroep — squeeze-B-classificatie blijft intact.
 *
 * N_G = HKDF-SHA256(client_random, server_random, "PrismPass-N_G-v1"),
 * client-side samengesteld, 253-bit-truncatie (Model C, N_G-formule,
 * ongewijzigd, hier niet heropend).
 *
 * X-signaal (4D-onderzoek): server_random zelf, herschreven als
 * veldelement — dezelfde rol als N2 bij C. Reden: de bestaande serverzijdige
 * eigendomscontrole (/api/zkp/verifieer-login, regel ~650-659) vergelijkt een
 * publiek signaal via directe BigInt-gelijkheid tegen de rauwe nonce-hex.
 * N_G is een HKDF-afgeleide waarde, dus géén rauwe nonce — kan die
 * vergelijking dus nooit zelf doorstaan. X draagt daarom de rauwe
 * nonce-waarde, zodat een (toekomstig, zelfstandig) G-verificatie-endpoint
 * dezelfde eigendomscontrole-mechaniek kan hergebruiken.
 *
 * Kwadratische constraint (xBinding <== X * X), zelfde reden als bij N2:
 * X gaat niet de Poseidon-hash in, dus een lineaire doorvoer zou door
 * circom's optimizer worden weggeoptimaliseerd tot een triviale alias
 * (bevestigd bij een eerdere poging met N2, zie w_verificatie.circom).
 *
 * De server ontvangt:
 *   - N_G (publiek, sessie-vers, gaat de Poseidon-hash in)
 *   - G   (publiek, opgeslagen/afgeleide EKey-precursor)
 *   - X   (publiek, server_random als veldelement — sessiebinding, gaat NIET
 *          de Poseidon-hash in)
 *
 * De server ontvangt NOOIT:
 *   - W zelf (private input, de PRF-bronwaarde)
 */

include "node_modules/circomlib/circuits/poseidon.circom";

template WVerificatieG() {

    // ── Private input (verlaat het apparaat nooit) ────────────────────
    signal input W;    // PRF-afgeleide bronwaarde, 253-bit veldelement

    // ── Public inputs (server mag deze kennen) ────────────────────────
    signal input N_G;  // HKDF(client_random, server_random) — sessie-vers
    signal input G;    // Poseidon_tag2(W, N_G)
    signal input X;    // server_random als veldelement — sessiebinding, niet in Poseidon

    // ── Constraint: G = Poseidon met initialState=2 (DOMAIN_TAG_G) ────
    component hasher = PoseidonEx(2, 1);
    hasher.initialState <== 2;
    hasher.inputs[0] <== W;
    hasher.inputs[1] <== N_G;
    hasher.out[0] === G;

    // ── Constraint: X-binding (kwadratisch, niet weg te optimaliseren
    // tot een simpele alias — zie toelichting bovenaan) ───────────────
    signal xBinding;
    xBinding <== X * X;
}

component main {public [N_G, G, X]} = WVerificatieG();
