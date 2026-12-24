pragma circom 2.0.0;

/*
 * w_verificatie.circom
 * PrismPass — ZKP Bewijs-van-kennis-van-W Circuit
 * I. Smid-Woelders
 *
 * Bewijst: de opsteller kent een W die, samen met het publiek bekende N1,
 * het opgeslagen commitment C oplevert — zonder W zelf te onthullen.
 *
 * Vervolg op de registratie-uitbreiding (C = Poseidon(W, N1), opgeslagen in
 * credentials.poseidon_c) — dit circuit is de verificatiestap die daarop
 * voortbouwt. Zelfde Poseidon(2)-opzet als het bewezen KeuzeCommitment-
 * circuit (keuze_commitment.circom).
 *
 * De server ontvangt:
 *   - N1 (publiek, tagId — permanent per account, geen geheimhoudingsvereiste)
 *   - C  (publiek, opgeslagen commitment uit de registratie)
 *   - N2 (publiek, sessie-nonce — uitsluitend ter binding van dit bewijs aan
 *         de huidige sessie; gaat NIET de Poseidon-hash in)
 *
 * De server ontvangt NOOIT:
 *   - W zelf (private input, de PRF-bronwaarde)
 *
 * Geen categorie-achtige output nodig zoals bij KeuzeCommitment — geldig of
 * ongeldig volgt uit de Poseidon-constraint plús de N2-doorvoer-constraint
 * hieronder.
 *
 * N2-binding: een kwadratische constraint (n2Binding <== N2 * N2) forceert
 * N2 in een echte R1CS-rij, zonder N2 in de Poseidon-hash op te nemen.
 * BELANGRIJK: een simpele lineaire doorvoer (n2Binding <== N2) volstaat NIET
 * — circom's optimizer elimineert zo'n triviale 1-op-1-alias volledig (bij
 * een eerdere poging kreeg n2Binding daardoor witness-index -1 in het .sym-
 * bestand: compleet verwijderd, geen constraint, identieke R1CS-hash als
 * zonder de regel). Een kwadratische constraint kán niet worden weg-
 * geoptimaliseerd tot een simpele alias, en geeft N2 zo een niet-triviale
 * kolom in de constraint-matrix. Daardoor verifieert een bewijs alleen nog
 * bij precies de N2-waarde waarmee het gemaakt is — een bewijs met N2_a
 * verifieert niet meer tegen publieke input N2_b (geverifieerd).
 * De single-use-afdwinging van N2 blijft daarnaast server-side
 * geregeld (bestaande code, hier niet aangeraakt) — dit circuit voegt de
 * cryptografische binding toe die daar los van staat.
 */

// Poseidon hash functie (circomlib)
include "node_modules/circomlib/circuits/poseidon.circom";

template WVerificatie() {

    // ── Private input (verlaat het apparaat nooit) ────────────────────
    signal input W;    // PRF-afgeleide bronwaarde, 253-bit veldelement

    // ── Public inputs (server mag deze kennen) ────────────────────────
    signal input N1;   // tagId — permanent per account, publiek
    signal input C;    // Poseidon(W, N1) — opgeslagen bij registratie
    signal input N2;   // sessie-nonce — alleen bewijsbinding, niet in Poseidon


    // ── Constraint: C = Poseidon(W, N1) ───────────────────────────────
    component hasher = Poseidon(2);
    hasher.inputs[0] <== W;
    hasher.inputs[1] <== N1;
    hasher.out === C;

    // ── Constraint: N2-binding (geen Poseidon; kwadratisch, niet weg te
    // optimaliseren tot een simpele alias — zie toelichting bovenaan) ──
    signal n2Binding;
    n2Binding <== N2 * N2;
}

component main {public [N1, C, N2]} = WVerificatie();
