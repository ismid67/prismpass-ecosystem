// Server-verificatie 18+ (geen route naar buiten). Patroon: lib/b3-verifieer.mjs.
// Uitkomst { uitkomst, reden }: uitkomst is een van UITKOMSTEN (het enige dat naar buiten zou gaan);
// reden is een vaste interne code zonder waarden (voor de tests). Gooit nooit en logt niets.
// Gesimuleerde uitgever (A1, lijst niet ondertekend): "geslaagd" betekent alleen dat het bewijs klopt gegeven
// de lijst van de uitgever, volgens de tests in deze ronde.
import * as snarkjs from 'snarkjs';
import { readFileSync } from 'node:fs';
import { challengeNaarVeldelement } from './a-crypto.mjs';
import { formulierTekst, formulierHash } from './challenge-opslag18.mjs';

export const UITKOMSTEN = Object.freeze(['geslaagd', 'geweigerd', 'ongeldig_of_verlopen', 'uitgever_niet_bereikbaar']);
export const REDENEN = Object.freeze(['OK', 'INSTELLING_ONGELDIG', 'BEWIJS_VORM', 'DREMPEL_ONGELIJK', 'JAAR_ONGELIJK',
  'CHALLENGE_ONGELDIG', 'UITGEVER_NIET_BEREIKBAAR', 'ROOT_ONGELIJK', 'C_ONGELDIG', 'SESSIE_ONGELDIG', 'SESSIE_VERLOPEN',
  'BEWIJS_ONGELDIG', 'ONVERWACHT']);
export const STANDAARD_DREMPEL = 19;                          // besluit: huidig jaar - geboortejaar >= 19
export const STANDAARD_MAX_LEEFTIJD_MS = 60 * 60 * 1000;      // 60 min, instelbaar
export const A_SESSIE_TTL_MS = 24 * 60 * 60 * 1000;           // nooit boven 24 uur
export const VKEY = JSON.parse(readFileSync(new URL('../build/prismid_18plus_verification_key.json', import.meta.url), 'utf8'));
export const AANTAL_PUBLIEK = 6;   // [C, challenge, S, root_van_merkle, huidig_jaar, drempel], gemeten in .sym
export const jaarVan = (ms) => new Date(ms).getUTCFullYear();  // B: UTC

const VELD_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const isVeldelement = (s) => typeof s === 'string' && /^[0-9]{1,77}$/.test(s) && BigInt(s) < VELD_R;
const isRij = (p, n) => Array.isArray(p) && p.length === n;
function bewijsVormOk(b) {
  if (!b || typeof b !== 'object') return false;
  if (!isRij(b.pi_a, 3) || !b.pi_a.every(isVeldelement)) return false;
  if (!isRij(b.pi_c, 3) || !b.pi_c.every(isVeldelement)) return false;
  if (!isRij(b.pi_b, 3) || !b.pi_b.every((r) => isRij(r, 2) && r.every(isVeldelement))) return false;
  return true;
}
const uit = (uitkomst, reden) => ({ uitkomst, reden });
const ongeldig = (reden) => uit('ongeldig_of_verlopen', reden);

// opties: { verbruikChallenge(challenge, nu, formulierhash) -> bool, leesRoot() -> string|null,
//           klok = Date.now, drempel = 19, maxLeeftijdMs = 60 min, vkey = VKEY }
export async function verifieer18plus({ bewijs, publicSignals } = {}, { challenge, poseidonC, sessie } = {}, opties = {}) {
  try {
    const { verbruikChallenge, leesRoot, klok = Date.now, drempel = STANDAARD_DREMPEL,
      maxLeeftijdMs = STANDAARD_MAX_LEEFTIJD_MS, vkey = VKEY } = opties;
    if (typeof verbruikChallenge !== 'function' || typeof leesRoot !== 'function' || typeof klok !== 'function' ||
        !Number.isInteger(drempel) || drempel < 1 || drempel > 255 ||
        !Number.isSafeInteger(maxLeeftijdMs) || maxLeeftijdMs <= 0 || maxLeeftijdMs > A_SESSIE_TTL_MS) {
      return ongeldig('INSTELLING_ONGELDIG');
    }
    // 1. vorm van publicSignals (aantal, alleen cijfers, lengte, < r) en van het bewijs
    if (!Array.isArray(publicSignals) || publicSignals.length !== AANTAL_PUBLIEK ||
        !publicSignals.every(isVeldelement) || !bewijsVormOk(bewijs)) {
      return ongeldig('BEWIJS_VORM');
    }
    const [psC, psChallenge, , psRoot, psJaar, psDrempel] = publicSignals;
    // 2. drempel en huidig_jaar gelijk aan de instelling en het jaar van de server (bij twijfel weigeren)
    const nu = klok();
    if (!Number.isSafeInteger(nu) || nu < 0) return ongeldig('INSTELLING_ONGELDIG');
    if (psDrempel !== String(drempel)) return ongeldig('DREMPEL_ONGELIJK');
    if (psJaar !== String(jaarVan(nu))) return ongeldig('JAAR_ONGELIJK');
    // 3. challenge: gelijk aan de uitgegeven challenge, eenmalig, niet verlopen, met de verwachte formulierhash.
    //    Verbruik voor de verdere stappen (patroon B3): elke verdere uitkomst is definitief.
    const chVeld = challengeNaarVeldelement(challenge);
    if (chVeld === null || chVeld.toString(10) !== psChallenge) return ongeldig('CHALLENGE_ONGELDIG');
    const verwacht = formulierHash(formulierTekst(drempel));
    if ((await verbruikChallenge(challenge, nu, verwacht)) !== true) return ongeldig('CHALLENGE_ONGELDIG');
    // 4. Root van Merkle gelijk aan die van de huidige lijst (eerder gelezen; niet per bewijs opgehaald)
    let root = null;
    try { root = await leesRoot(); } catch { root = null; }
    if (!isVeldelement(root)) return uit('uitgever_niet_bereikbaar', 'UITGEVER_NIET_BEREIKBAAR');
    if (root !== psRoot) return uit('geweigerd', 'ROOT_ONGELIJK');
    // 5. C gelijk aan poseidonC van de A-sessie
    if (!isVeldelement(poseidonC) || poseidonC !== psC) return ongeldig('C_ONGELDIG');
    if (!sessie || typeof sessie !== 'object' || sessie.poseidonC !== poseidonC) return ongeldig('C_ONGELDIG');
    // 6. sessie geldig en 0 <= leeftijd < N (precies N = verlopen; onleesbaar of toekomstig = verlopen)
    if (sessie.status !== 'geldig') return ongeldig('SESSIE_ONGELDIG');
    const ruw = sessie.aangemaakt;
    const aangemaakt = typeof ruw === 'number' ? ruw
      : (typeof ruw === 'string' && /^[0-9]{1,16}$/.test(ruw) ? Number(ruw) : NaN);
    const leeftijd = nu - aangemaakt;
    if (!(Number.isFinite(leeftijd) && leeftijd >= 0 && leeftijd < maxLeeftijdMs)) return ongeldig('SESSIE_VERLOPEN');
    // 7. groth16 met de eigen vkey (zonder logger)
    let geldig = false;
    try { geldig = await snarkjs.groth16.verify(vkey, publicSignals, bewijs); } catch { geldig = false; }
    return geldig === true ? uit('geslaagd', 'OK') : ongeldig('BEWIJS_ONGELDIG');
  } catch {
    return ongeldig('ONVERWACHT');
  }
}
