// Laadt de Poseidon- en omzetfuncties uit de A-code (byte-exacte kopie van
// a-server/public/webauthn-crypto.js) in een eigen vm-context zonder globals (geen netwerk,
// geen navigator, geen fs). node:vm is geen beveiligingsgrens; wat hier beschermt is de hash-pin. Het bestand wordt
// niet gewijzigd.
// v3 (P5 (2)): de pin staat niet meer hier maar in modules/modules.json (module "webauthn-crypto"). Ontbreekt de
// module, wijkt het pad af of klopt de hash niet: fout A_BRON_HASH_AFWIJKEND:webauthn-crypto (alleen die vaste code,
// ook in de stack), en de brug start niet.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import vm from 'node:vm';

const MODULE = 'webauthn-crypto';
const PAD = 'bron-a/webauthn-crypto.js';
function pinFout() { const e = new Error(`A_BRON_HASH_AFWIJKEND:${MODULE}`); e.stack = e.message; return e; }
let pin = null;
try {
  const m = JSON.parse(readFileSync(new URL('../modules/modules.json', import.meta.url), 'utf8'));
  pin = Array.isArray(m?.modules) ? m.modules.find((x) => x?.naam === MODULE) ?? null : null;
} catch { pin = null; }
if (!pin || pin.bestand !== PAD || typeof pin.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(pin.sha256)) throw pinFout();
export const A_BRON_SHA256 = pin.sha256;
const bron = readFileSync(new URL('../' + PAD, import.meta.url));
if (createHash('sha256').update(bron).digest('hex') !== A_BRON_SHA256) throw pinFout();

const ctx = vm.createContext({});
vm.runInContext(bron.toString('utf8'), ctx, { filename: 'webauthn-crypto.js' });

export const poseidon2 = (a, b) => ctx.poseidon2(a, b);                     // tag 0 (C)
export const poseidonGetagd = (a, b, tag) => ctx.poseidonGetagd(a, b, tag);  // instelbare initialState
export const wNaarVeldelement = (bytes) => ctx.wNaarVeldelement(Uint8Array.from(bytes));
export const tagIdNaarVeldelement = (hex) => ctx.tagIdNaarVeldelement(hex);

// Challenge van B (stubvorm: base64url van 32 bytes, 43 tekens) -> veldelement, met dezelfde
// big-endian 253-bit-omzetting als W (wNaarVeldelement uit A). Een functie; null bij een andere vorm.
const CHALLENGE = /^[A-Za-z0-9_-]{43}$/;
export function challengeNaarVeldelement(challenge) {
  if (typeof challenge !== 'string' || !CHALLENGE.test(challenge)) return null;
  const bytes = Buffer.from(challenge, 'base64url');
  if (bytes.length !== 32) return null;
  return wNaarVeldelement(bytes);
}
export const TAG_C = 0n;
export const TAG_G = 2n;
export const TAG_S = 3n;
