// B-verificatie stap 3 (geen route naar buiten). Uitkomst { ok: true } of
// { ok: false, reden } met een vaste reden zonder waarden. Gooit nooit en logt niets.
// v3.1 (P4 (2)): de verification key wordt bij het laden getoetst tegen de sha256 in modules/modules.json (module
// "b3-circuit", bestand prismid_b3_verification_key.json). Ontbreekt de pin of wijkt de hash af: fout
// A_BRON_HASH_AFWIJKEND:b3-circuit (alleen die vaste code, ook in de stack), en de brug start niet. Zelfde vorm als de
// pin van webauthn-crypto in lib/a-crypto.mjs.
// v3.1 (P4 (3)): de coördinaten van pi_a, pi_b en pi_c zijn elementen van het basisveld van BN254 en worden tegen q
// getoetst; publicSignals zijn elementen van het scalairveld en blijven tegen r getoetst.
import * as snarkjs from 'snarkjs';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { challengeNaarVeldelement } from './a-crypto.mjs';

export const STANDAARD_MAX_LEEFTIJD_MS = 60 * 60 * 1000;   // besluit: 60 min, instelbaar
export const A_SESSIE_TTL_MS = 24 * 60 * 60 * 1000;         // A: SESSIE_TTL_MS; B mag nooit ruimer zijn
export const REDENEN = Object.freeze(['INSTELLING_ONGELDIG', 'BEWIJS_VORM', 'CHALLENGE_ONGELDIG', 'C_ONGELDIG',
  'SESSIE_ONGELDIG', 'SESSIE_VERLOPEN', 'BEWIJS_ONGELDIG', 'ONVERWACHT']);

const MODULE = 'b3-circuit';
const VK_PAD = 'build/prismid_b3_verification_key.json';
function pinFout() { const e = new Error(`A_BRON_HASH_AFWIJKEND:${MODULE}`); e.stack = e.message; return e; }
let pin = null;
try {
  const m = JSON.parse(readFileSync(new URL('../modules/modules.json', import.meta.url), 'utf8'));
  const mod = Array.isArray(m?.modules) ? m.modules.find((x) => x?.naam === MODULE) : null;
  pin = Array.isArray(mod?.bestanden) ? mod.bestanden.find((b) => b?.naam === 'prismid_b3_verification_key.json') ?? null : null;
} catch { pin = null; }
if (!pin || pin.pad !== VK_PAD || typeof pin.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(pin.sha256)) throw pinFout();
const vkBytes = (() => { try { return readFileSync(new URL('../' + VK_PAD, import.meta.url)); } catch { throw pinFout(); } })();
if (createHash('sha256').update(vkBytes).digest('hex') !== pin.sha256) throw pinFout();
export const VKEY_SHA256 = pin.sha256;
export const VKEY = JSON.parse(vkBytes.toString('utf8'));
export const AANTAL_PUBLIEK = 3;   // [C, challenge, S], gemeten in build/prismid_b3.sym

// BN254 (in snarkjs "bn128"). r = orde van de groep = scalairveld (publieke signalen); q = basisveld (coördinaten).
// Bron van beide constanten: ffjavascript 0.3.1 (afhankelijkheid van snarkjs 0.7.6), getCurveFromName('bn128').r en .q
// (build/main.cjs: bn128q); dezelfde q staat in de circom-documentatie als priemgetal van het basisveld van BN254.
export const VELD_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
export const VELD_Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
const isVeldelement = (s) => typeof s === 'string' && /^[0-9]{1,77}$/.test(s) && BigInt(s) < VELD_R;
const isCoordinaat = (s) => typeof s === 'string' && /^[0-9]{1,77}$/.test(s) && BigInt(s) < VELD_Q;
const isRij = (p, n) => Array.isArray(p) && p.length === n;
export function bewijsVormOk(b) {
  if (!b || typeof b !== 'object') return false;
  if (!isRij(b.pi_a, 3) || !b.pi_a.every(isCoordinaat)) return false;
  if (!isRij(b.pi_c, 3) || !b.pi_c.every(isCoordinaat)) return false;
  if (!isRij(b.pi_b, 3) || !b.pi_b.every((r) => isRij(r, 2) && r.every(isCoordinaat))) return false;
  return true;
}
const weiger = (reden) => ({ ok: false, reden });

// opties: { verbruikChallenge(challenge, nu) -> bool, klok = Date.now, maxLeeftijdMs = 60 min, vkey = VKEY }
export async function verifieerBewijs({ bewijs, publicSignals } = {}, { challenge, poseidonC, sessie } = {}, opties = {}) {
  try {
    const { verbruikChallenge, klok = Date.now, maxLeeftijdMs = STANDAARD_MAX_LEEFTIJD_MS, vkey = VKEY } = opties;
    if (typeof verbruikChallenge !== 'function' || typeof klok !== 'function' ||
        !Number.isSafeInteger(maxLeeftijdMs) || maxLeeftijdMs <= 0 || maxLeeftijdMs > A_SESSIE_TTL_MS) {
      return weiger('INSTELLING_ONGELDIG');
    }
    // 1. vorm van publicSignals en bewijs
    if (!Array.isArray(publicSignals) || publicSignals.length !== AANTAL_PUBLIEK ||
        !publicSignals.every(isVeldelement) || !bewijsVormOk(bewijs)) {
      return weiger('BEWIJS_VORM');
    }
    // 2. challenge gelijk aan de uitgegeven challenge, daarna eenmalig verbruikt (patroon stub: verbruik voor
    //    verify, zodat elke verdere uitkomst definitief is en een herhaling wordt geweigerd)
    const chVeld = challengeNaarVeldelement(challenge);
    if (chVeld === null || chVeld !== publicSignals[1]) return weiger('CHALLENGE_ONGELDIG');
    const nu = klok();
    if (!Number.isSafeInteger(nu) || (await verbruikChallenge(challenge, nu)) !== true) return weiger('CHALLENGE_ONGELDIG');
    // 3. C gelijk aan poseidon_c van de A-sessie, en die C hoort bij de opgegeven sessie
    if (!isVeldelement(poseidonC) || poseidonC !== publicSignals[0]) return weiger('C_ONGELDIG');
    if (!sessie || typeof sessie !== 'object' || sessie.poseidonC !== poseidonC) return weiger('C_ONGELDIG');
    // 4. sessie geldig en 0 <= leeftijd < N; onleesbaar of toekomstig = verlopen; precies N = verlopen
    if (sessie.status !== 'geldig') return weiger('SESSIE_ONGELDIG');
    const ruw = sessie.aangemaakt;
    const aangemaakt = typeof ruw === 'number' ? ruw
      : (typeof ruw === 'string' && /^[0-9]{1,16}$/.test(ruw) ? Number(ruw) : NaN);
    const leeftijd = nu - aangemaakt;
    if (!(Number.isFinite(leeftijd) && leeftijd >= 0 && leeftijd < maxLeeftijdMs)) return weiger('SESSIE_VERLOPEN');
    // 5. groth16 met de eigen vkey (zonder logger)
    let geldig = false;
    try { geldig = await snarkjs.groth16.verify(vkey, publicSignals, bewijs); } catch { geldig = false; }
    return geldig === true ? { ok: true } : weiger('BEWIJS_ONGELDIG');
  } catch {
    return weiger('ONVERWACHT');
  }
}
