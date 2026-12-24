// Serverronde 18+: de 18+-stap van B, met het bestaande brugtoken (één passkey-vraag).
// Eigen module naast lib/brug.mjs (die blijft ongewijzigd). Geen HTTP hier (zie server.mjs).
//   POST /b/18plus-begin    {token, index}
//        -> 200 {options, wPrfSalt, tagId, drempel, huidigJaar, root_van_merkle, pad, richting}
//        -> 200 {uitkomst} als er geen bruikbare lijst is (uitgever_niet_bereikbaar, of ongeldig_of_verlopen bij C4)
//   POST /b/18plus-begin    {token}          (clientronde, route 2: index weggelaten; leest de lijst niet)
//        -> 200 {options, wPrfSalt, tagId, drempel, huidigJaar}, ook bij een lege, ontbrekende of ongeldige lijst
//   POST /b/18plus-complete {token, assertie, bewijs, publicSignals}
//        -> 200 {uitkomst}: geslaagd | geweigerd | ongeldig_of_verlopen | uitgever_niet_bereikbaar (nooit reden, R03)
// Vorm- of tokenfouten, en een assertie die niet klopt: { ok: false, code } -> server.mjs maakt er 403 {"ok":false} van.
// De reden gaat alleen als vaste code naar de log (logCode); nooit token, challenge, C, blad, pad, bewijs of signalen.
// Het blad wordt in de browser berekend (C2); B krijgt alleen de index van de plaats in de lijst.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { verifyAuthenticationResponse } from '@simplewebauthn/server';
import { verifieer18plus, UITKOMSTEN, jaarVan } from './verifieer18plus.mjs';
import { maakChallengeOpslag, formulierTekst, formulierHash } from './challenge-opslag18.mjs';

// ── pin van de verification key (zelfde patroon als lib/a-crypto.mjs met webauthn-crypto) ──
const MODULE = '18plus-circuit';
const VKEY_PAD = 'build/prismid_18plus_verification_key.json';
function pinFout() { const e = new Error(`PIN_AFWIJKEND:${MODULE}`); e.stack = e.message; return e; }
let pin = null;
try {
  const m = JSON.parse(readFileSync(new URL('../modules/modules.json', import.meta.url), 'utf8'));
  pin = Array.isArray(m?.modules) ? m.modules.find((x) => x?.naam === MODULE) ?? null : null;
} catch { pin = null; }
if (!pin || pin.bestand !== VKEY_PAD || typeof pin.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(pin.sha256)) throw pinFout();
export const VKEY_SHA256 = createHash('sha256').update(readFileSync(new URL('../' + VKEY_PAD, import.meta.url))).digest('hex');
if (VKEY_SHA256 !== pin.sha256) throw pinFout();

// ── kleine hulpen, gelijk aan lib/brug.mjs (:9-58); daar niet geëxporteerd, en brug.mjs blijft ongewijzigd ──
const sha256hex = (s) => createHash('sha256').update(s, 'utf8').digest('hex');
const TOKEN = /^[A-Za-z0-9_-]{43}$/;
const CHALLENGE = /^[A-Za-z0-9_-]{43}$/;
const HEX64 = /^[0-9a-fA-F]{64}$/;
const B64URL = /^[A-Za-z0-9_-]+$/;
const weiger = (code) => ({ ok: false, code });
function sessieOk(rij, nu, maxMs) {
  if (!rij || rij.status !== 'geldig') return 'SESSIE_NIET_GELDIG';
  const a = typeof rij.aangemaakt === 'number' ? rij.aangemaakt
    : (typeof rij.aangemaakt === 'string' && /^[0-9]{1,16}$/.test(rij.aangemaakt) ? Number(rij.aangemaakt) : NaN);
  const leeftijd = nu - a;
  if (!(Number.isFinite(leeftijd) && leeftijd >= 0 && leeftijd < maxMs)) return 'SESSIE_TE_OUD';
  return null;
}
function challengeUitClientData(assertie) {
  try {
    const cd = assertie?.response?.clientDataJSON;
    if (typeof cd !== 'string' || cd.length > 4096) return null;
    const ch = JSON.parse(Buffer.from(cd, 'base64url').toString('utf8'))?.challenge;
    return typeof ch === 'string' && CHALLENGE.test(ch) ? ch : null;
  } catch { return null; }
}
function herkomstOk(assertie, verwachteOrigin) {
  try {
    const cd = JSON.parse(Buffer.from(assertie?.response?.clientDataJSON, 'base64url').toString('utf8'));
    if (!cd || typeof cd !== 'object' || Array.isArray(cd)) return false;
    if (Object.hasOwn(cd, 'crossOrigin') && cd.crossOrigin !== false) return false;
    if (Object.hasOwn(cd, 'topOrigin') && cd.topOrigin !== verwachteOrigin) return false;
    return true;
  } catch { return false; }
}
function credentialIdOk(s) {
  if (typeof s !== 'string' || s.length === 0 || s.length > 1364 || !B64URL.test(s) || s.length % 4 === 1) return false;
  const n = Buffer.from(s, 'base64url').length;
  return n >= 1 && n <= 1023;
}

// Een lijst die er niet is of niet klopt: uitgever_niet_bereikbaar; een verlopen lijst (C4): ongeldig_of_verlopen.
const uitkomstZonderLijst = (staat) => (staat.status === 'verlopen' ? 'ongeldig_of_verlopen' : 'uitgever_niet_bereikbaar');

// deps: { db (brug-db), config, lezer (root-lezer), opslag = maakChallengeOpslag(), klok, verifieerAssertie, verifieer }
export function maakBrug18({ db, config, lezer, opslag = maakChallengeOpslag(), klok = Date.now,
  verifieerAssertie = verifyAuthenticationResponse, verifieer = verifieer18plus }) {
  const nuMs = () => { const n = klok(); if (!Number.isSafeInteger(n) || n < 0) throw new Error('KLOK'); return n; };
  const drempel = config.DREMPEL_18PLUS;
  const fh = formulierHash(formulierTekst(drempel));

  async function begin(body) {
    const token = body?.token;
    // Clientronde 18+ (route 2): index is optioneel. Zonder index (veld afwezig): alleen de opties voor de
    // passkey-stap, zonder lijst en zonder pad; het pad haalt de pagina daarna bij de demo-route. Met index: ongewijzigd.
    const metIndex = !!body && typeof body === 'object' && Object.hasOwn(body, 'index');
    const index = metIndex ? body.index : undefined;
    if (typeof token !== 'string' || !TOKEN.test(token)) return weiger('INVOER');
    if (metIndex && (!Number.isSafeInteger(index) || index < 0 || index > 255)) return weiger('INVOER');
    const nu = nuMs();
    const tokenHash = sha256hex(token);
    const rij = await db.zoekOpenToken(tokenHash, nu);
    if (!rij) return weiger('TOKEN_ONGELDIG');
    if (rij.service_id !== config.SERVICE_ID || !(await db.serviceActief(rij.service_id))) return weiger('DIENST');
    const a = await db.leesBegin(rij.comm, token, nu);
    if (!Array.isArray(a) || a.length !== 1) return weiger('ACCOUNT');
    const sf = sessieOk(a[0], nu, config.SESSIE_MAX_LEEFTIJD_MS);
    if (sf) return weiger(sf);
    if (a[0].sessie_hash !== rij.sessie_hash) return weiger('SESSIE_ANDERS');
    const { credential_id: credId, wprf_salt: salt, tag_id: tagId } = a[0];
    if (typeof credId !== 'string' || credId.length === 0 || !HEX64.test(salt ?? '') || !HEX64.test(tagId ?? '')) return weiger('CREDENTIAL_ONVOLLEDIG');
    if (!credentialIdOk(credId)) return weiger('CREDENTIAL_ID_VORM');
    let p = null;
    if (metIndex) {
      // De lijst vlak voor het bewijs opnieuw lezen (C5: geen geschiedenis; de pagina krijgt de huidige Root van Merkle).
      await lezer.ververs();
      const staat = lezer.staat();
      if (staat.status !== 'ok') return { ok: true, data: { uitkomst: uitkomstZonderLijst(staat) }, logCode: staat.reden };
      p = lezer.pad(index);
      if (!p) return weiger('INDEX');
    }
    const challenge = opslag.maakChallenge(nu, fh);
    // Ook in de tokentabel: complete verbruikt token en challenge samen (compare-and-swap), zoals brug-complete.
    if (!(await db.zetChallenge(tokenHash, sha256hex(challenge), nu))) return weiger('TOKEN_ONGELDIG');
    const data = {
      options: { challenge, rpId: config.RP_ID, timeout: config.WEBAUTHN_TIMEOUT_MS, userVerification: 'required',
        allowCredentials: [{ id: credId, type: 'public-key' }] },
      wPrfSalt: salt.toLowerCase(),
      tagId: tagId.toLowerCase(),
      drempel,
      huidigJaar: jaarVan(nu),
    };
    if (p) { data.root_van_merkle = p.root_van_merkle; data.pad = p.pad; data.richting = p.richting; }
    return { ok: true, data };
  }

  async function complete(body) {
    const token = body?.token;
    const assertie = body?.assertie;
    if (typeof token !== 'string' || !TOKEN.test(token) || !assertie || typeof assertie !== 'object' || Array.isArray(assertie)) return weiger('INVOER');
    const challenge = challengeUitClientData(assertie);
    if (!challenge) return weiger('INVOER');
    const nu = nuMs();
    const tokenHash = sha256hex(token);
    // 1. token en challenge samen verbruiken (één rij); elke latere uitkomst is definitief (R02)
    const aantal = await db.verbruik(tokenHash, sha256hex(challenge), nu);
    if (aantal !== 1) return weiger('TOKEN_OF_CHALLENGE');
    const rij = await db.leesVerbruikt(tokenHash, nu);
    if (!rij) return weiger('ONVERWACHT');
    if (rij.service_id !== config.SERVICE_ID || !(await db.serviceActief(rij.service_id))) return weiger('DIENST');
    const a = await db.leesComplete(rij.comm, token, nu);
    if (!Array.isArray(a) || a.length !== 1) return weiger('ACCOUNT');
    const c = a[0];
    if (typeof c.credential_id !== 'string' || typeof c.public_key !== 'string') return weiger('ACCOUNT');
    // 2. B controleert zelf de assertie (besluit "defaults akkoord"), zoals brug-complete
    if (!herkomstOk(assertie, config.EXPECTED_ORIGIN)) return weiger('HERKOMST');
    let geverifieerd = false;
    try {
      const v = await verifieerAssertie({
        response: assertie, expectedChallenge: challenge, expectedOrigin: config.EXPECTED_ORIGIN, expectedRPID: config.RP_ID,
        requireUserVerification: true,
        credential: { id: c.credential_id, publicKey: Buffer.from(c.public_key, 'base64url'), counter: 0 },
      });
      geverifieerd = v?.verified === true && v?.authenticationInfo?.userVerified === true
        && v?.authenticationInfo?.origin === config.EXPECTED_ORIGIN && v?.authenticationInfo?.rpID === config.RP_ID;
    } catch { geverifieerd = false; }
    if (!geverifieerd) return weiger('ASSERTIE');
    // 3. credential gelijk aan die van het token
    let commUitCredential = null;
    try {
      if (assertie.id === assertie.rawId && assertie.id === c.credential_id) {
        commUitCredential = createHash('sha256').update(Buffer.from(assertie.rawId, 'base64url')).digest('hex').slice(0, 16);
      }
    } catch { commUitCredential = null; }
    if (commUitCredential !== rij.comm) return weiger('CREDENTIAL');
    // 4. A-sessie geldig en dezelfde
    const sf = sessieOk(c, nu, config.SESSIE_MAX_LEEFTIJD_MS);
    if (sf) return weiger(sf);
    if (c.sessie_hash !== rij.sessie_hash) return weiger('SESSIE_ANDERS');
    // 5. het 18+-bewijs (verifieer18plus ongewijzigd: verbruikt de 18+-challenge in het geheugen vóór de lijstcontrole)
    let r = await verifieer(
      { bewijs: body?.bewijs, publicSignals: body?.publicSignals },
      { challenge, poseidonC: c.poseidon_c, sessie: { poseidonC: c.poseidon_c, status: c.status, aangemaakt: c.aangemaakt } },
      { verbruikChallenge: opslag.verbruikChallenge, leesRoot: lezer.huidig, klok: () => nu, drempel,
        maxLeeftijdMs: config.SESSIE_MAX_LEEFTIJD_MS },
    );
    if (r?.uitkomst === 'uitgever_niet_bereikbaar' && lezer.staat().status === 'verlopen') r = { uitkomst: 'ongeldig_of_verlopen', reden: 'LIJST_VERLOPEN' };
    let uitkomst = UITKOMSTEN.includes(r?.uitkomst) ? r.uitkomst : 'ongeldig_of_verlopen';
    let reden = typeof r?.reden === 'string' ? r.reden : 'ONVERWACHT';
    // 6. bij geslaagd: de A-sessie vlak voor het antwoord opnieuw lezen (zoals brug-complete, v2 H2)
    if (uitkomst === 'geslaagd') {
      const a2 = await db.leesComplete(rij.comm, token, nu);
      const sf2 = Array.isArray(a2) && a2.length === 1 ? sessieOk(a2[0], nuMs(), config.SESSIE_MAX_LEEFTIJD_MS) : 'SESSIE_NIET_GELDIG';
      if (sf2 || a2[0].sessie_hash !== rij.sessie_hash) { uitkomst = 'ongeldig_of_verlopen'; reden = sf2 || 'SESSIE_ANDERS'; }
    }
    return { ok: true, data: { uitkomst }, logCode: reden === 'OK' ? null : reden };
  }

  return { begin, complete };
}
