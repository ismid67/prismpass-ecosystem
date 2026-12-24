// B-brug, logica van de drie stappen. Geen HTTP hier (zie server.mjs) en geen waarden in een uitkomst
// of log: een weigering is { ok: false, code } met een vaste code; server.mjs maakt daar één uniforme weigering van.
// Alle tijden in ms via een injecteerbare klok.
import { createHash, randomBytes } from 'node:crypto';
import { verifyAuthenticationResponse } from '@simplewebauthn/server';
import { verifieerBewijs as verifieerB3 } from './b3-verifieer.mjs';
import { maakChallengeV1 } from './challenge-formaat.mjs';

const sha256hex = (s) => createHash('sha256').update(s, 'utf8').digest('hex');
const TOKEN = /^[A-Za-z0-9_-]{43}$/;          // base64url van 32 bytes
const CHALLENGE = /^[A-Za-z0-9_-]{43}$/;
const SESSIE_ID = /^[\x21-\x7e]{1,64}$/;      // zelfde vorm als de stub (:43)
const HEX64 = /^[0-9a-fA-F]{64}$/;
const VELD = /^[0-9]{1,77}$/;
const weiger = (code) => ({ ok: false, code });

// Sessie uit een leesvorm: geldig, jong genoeg; onleesbaar of toekomstig = te oud (fail-closed, zoals b3-verifieer :48-54).
function sessieOk(rij, nu, maxMs) {
  if (!rij || rij.status !== 'geldig') return 'SESSIE_NIET_GELDIG';
  const a = typeof rij.aangemaakt === 'number' ? rij.aangemaakt
    : (typeof rij.aangemaakt === 'string' && /^[0-9]{1,16}$/.test(rij.aangemaakt) ? Number(rij.aangemaakt) : NaN);
  const leeftijd = nu - a;
  if (!(Number.isFinite(leeftijd) && leeftijd >= 0 && leeftijd < maxMs)) return 'SESSIE_TE_OUD';
  return null;
}

// Challenge uit clientDataJSON (base64url) zonder iets te vertrouwen; null bij elke afwijking.
function challengeUitClientData(assertie) {
  try {
    const cd = assertie?.response?.clientDataJSON;
    if (typeof cd !== 'string' || cd.length > 4096) return null;
    const ch = JSON.parse(Buffer.from(cd, 'base64url').toString('utf8'))?.challenge;
    return typeof ch === 'string' && CHALLENGE.test(ch) ? ch : null;
  } catch { return null; }
}

// v3.1 (P4 (1)): herkomst uit clientDataJSON, in B-eigen code (webauthn-crypto.js en @simplewebauthn ongewijzigd).
// Geweigerd: crossOrigin anders dan false (true, of een andere waarde dan een boolean), en een topOrigin die niet
// precies de verwachte origin is. Ontbreekt crossOrigin of topOrigin, dan telt dat niet als afwijking (oudere browsers
// zetten ze niet). false bij elke afwijking of als clientDataJSON niet te lezen is.
function herkomstOk(assertie, verwachteOrigin) {
  try {
    const cd = JSON.parse(Buffer.from(assertie?.response?.clientDataJSON, 'base64url').toString('utf8'));
    if (!cd || typeof cd !== 'object' || Array.isArray(cd)) return false;
    if (Object.hasOwn(cd, 'crossOrigin') && cd.crossOrigin !== false) return false;
    if (Object.hasOwn(cd, 'topOrigin') && cd.topOrigin !== verwachteOrigin) return false;
    return true;
  } catch { return false; }
}

// v3.1 (P4 (4)): het credential-ID uit de database gaat alleen naar de browser als het een geldige base64url-waarde is
// van 1 tot en met 1023 bytes (WebAuthn: credential-ID ten hoogste 1023 bytes).
const B64URL = /^[A-Za-z0-9_-]+$/;
function credentialIdOk(s) {
  if (typeof s !== 'string' || s.length === 0 || s.length > 1364 || !B64URL.test(s) || s.length % 4 === 1) return false;
  const n = Buffer.from(s, 'base64url').length;
  return n >= 1 && n <= 1023;
}

// v3.1 (P4 (6)): eenduidige logcode voor een bewijsfout. De redenen van b3-verifieer die al met BEWIJS_ beginnen,
// blijven zoals ze zijn (BEWIJS_VORM, BEWIJS_ONGELDIG); de andere krijgen het voorvoegsel (BEWIJS_C_ONGELDIG, ...).
const bewijsCode = (reden) => (typeof reden !== 'string' ? 'BEWIJS_ONBEKEND' : reden.startsWith('BEWIJS_') ? reden : 'BEWIJS_' + reden);

// deps: { db, config, klok = Date.now, verifieerBewijs = b3-verifieer, verifieerAssertie = simplewebauthn }
export function maakBrug({ db, config, klok = Date.now, verifieerBewijs = verifieerB3,
  verifieerAssertie = verifyAuthenticationResponse }) {
  const nuMs = () => { const n = klok(); if (!Number.isSafeInteger(n) || n < 0) throw new Error('KLOK'); return n; };

  // POST /b/brug-uitgifte {sessieId}
  async function uitgifte(body) {
    const sessieId = body?.sessieId;
    if (typeof sessieId !== 'string' || !SESSIE_ID.test(sessieId)) return weiger('INVOER');
    const nu = nuMs();
    if (!(await db.serviceActief(config.SERVICE_ID))) return weiger('DIENST');
    const rijen = await db.leesSessieId(sessieId);
    if (!Array.isArray(rijen) || rijen.length === 0) return weiger('SESSIE_ONBEKEND');
    if (rijen.length !== 1) return weiger('ONVERWACHT_AANTAL');
    const s = rijen[0];
    const sf = sessieOk(s, nu, config.SESSIE_MAX_LEEFTIJD_MS);
    if (sf) return weiger(sf);
    if (typeof s.poseidon_c !== 'string' || !VELD.test(s.poseidon_c)) return weiger('C_ONTBREEKT');   // NULL expliciet weigeren
    if (typeof s.comm !== 'string' || s.comm.length === 0) return weiger('ONVERWACHT');
    const token = randomBytes(32).toString('base64url');
    // v3 (C+): uitgifte via een procedure; B heeft geen DELETE en geen INSERT op bridge_tokens. De procedure
    // toetst sessie, dienst en C opnieuw en leidt comm en de sessie-hash zelf af; de controles hierboven blijven staan.
    // v3.1 (P4 (7)): geen opruimen meer per uitgifte (dat was een extra DELETE per verzoek, en een fout daarin liet de
    // uitgifte falen). De periodieke opruimer in server.mjs en UNIQUE(comm) begrenzen de tabel.
    const code = await db.uitgifte({ sessieId, tokenHash: sha256hex(token), serviceId: config.SERVICE_ID, nu,
      ttlMs: config.TOKEN_TTL_MS, maxLeeftijdMs: config.SESSIE_MAX_LEEFTIJD_MS });
    // v3.1 (P4 (6)): ONVERWACHT uit de procedure heet in de log UITGIFTE_ONVERWACHT (was OPSLAG).
    if (code !== 'OK') return weiger(code === 'ONVERWACHT' ? 'UITGIFTE_ONVERWACHT' : code);
    return { ok: true, data: { token } };
  }

  // POST /b/brug-begin {token}
  async function begin(body) {
    const token = body?.token;
    if (typeof token !== 'string' || !TOKEN.test(token)) return weiger('INVOER');
    const nu = nuMs();
    const tokenHash = sha256hex(token);
    const rij = await db.zoekOpenToken(tokenHash, nu);
    if (!rij) return weiger('TOKEN_ONGELDIG');
    if (rij.service_id !== config.SERVICE_ID || !(await db.serviceActief(rij.service_id))) return weiger('DIENST');
    // De sessie wordt hier al getoetst, zodat salt en N1 niet uitgaan voor een sessie die er niet meer is.
    // v2 (H3): de procedure levert alleen bij een open token van deze comm. v3 (C+): met het ruwe token.
    const a = await db.leesBegin(rij.comm, token, nu);
    if (!Array.isArray(a) || a.length !== 1) return weiger('ACCOUNT');
    const sf = sessieOk(a[0], nu, config.SESSIE_MAX_LEEFTIJD_MS);
    if (sf) return weiger(sf);
    if (a[0].sessie_hash !== rij.sessie_hash) return weiger('SESSIE_ANDERS');
    const { credential_id: credId, wprf_salt: salt, tag_id: tagId } = a[0];
    if (typeof credId !== 'string' || credId.length === 0 || !HEX64.test(salt ?? '') || !HEX64.test(tagId ?? '')) {
      return weiger('CREDENTIAL_ONVOLLEDIG');
    }
    // v3.1 (P4 (4)): vorm van het credential-ID vóór het de browser in gaat.
    if (!credentialIdOk(credId)) return weiger('CREDENTIAL_ID_VORM');
    const challenge = maakChallengeV1({ tokenHashHex: tokenHash, serviceId: rij.service_id });
    if (!(await db.zetChallenge(tokenHash, sha256hex(challenge), nu))) return weiger('TOKEN_ONGELDIG');
    return {
      ok: true,
      data: {
        options: {
          challenge,
          rpId: config.RP_ID,
          timeout: config.WEBAUTHN_TIMEOUT_MS,
          userVerification: 'required',
          allowCredentials: [{ id: credId, type: 'public-key' }],
        },
        wPrfSalt: salt.toLowerCase(),   // de pagina zet dit in extensions.prf.eval.first (zoals login.html bij A)
        tagId: tagId.toLowerCase(),     // N1, private invoer van het bewijs
      },
    };
  }

  // POST /b/brug-complete {token, assertie, bewijs, publicSignals}
  async function complete(body) {
    const token = body?.token;
    const assertie = body?.assertie;
    if (typeof token !== 'string' || !TOKEN.test(token) || !assertie || typeof assertie !== 'object') return weiger('INVOER');
    const challenge = challengeUitClientData(assertie);
    if (!challenge) return weiger('INVOER');
    const nu = nuMs();
    const tokenHash = sha256hex(token);

    // 1. Verbruik eerst: token en challenge samen, één rij, compare-and-swap. Elke latere weigering is definitief.
    const aantal = await db.verbruik(tokenHash, sha256hex(challenge), nu);
    if (aantal !== 1) return weiger('TOKEN_OF_CHALLENGE');
    const rij = await db.leesVerbruikt(tokenHash, nu);
    if (!rij) return weiger('ONVERWACHT');
    // v2 (H1): de dienst opnieuw toetsen; een intrekking tussen begin en complete telt.
    if (rij.service_id !== config.SERVICE_ID || !(await db.serviceActief(rij.service_id))) return weiger('DIENST');

    // v2 (H3): de procedure levert alleen voor de rij die dit verzoek net verbruikte (gebruikt_op = nu).
    // v3 (C+): met het ruwe token.
    const a = await db.leesComplete(rij.comm, token, nu);
    if (!Array.isArray(a) || a.length !== 1) return weiger('ACCOUNT');
    const c = a[0];
    if (typeof c.credential_id !== 'string' || typeof c.public_key !== 'string') return weiger('ACCOUNT');

    // 2. Assertie: origin, RP-ID-hash, challenge, UV verplicht (expliciet), handtekening. Teller: 0 meegeven =
    //    alleen lezen, nooit weigeren (PoC; A bewaart zijn teller ook niet, B6).
    // v3.1 (P4 (1)): eerst de herkomst (crossOrigin, topOrigin) in eigen code; het token is dan al verbruikt, zoals bij
    //    elke weigering na stap 1.
    if (!herkomstOk(assertie, config.EXPECTED_ORIGIN)) return weiger('HERKOMST');
    let geverifieerd = false;
    try {
      const v = await verifieerAssertie({
        response: assertie,
        expectedChallenge: challenge,
        expectedOrigin: config.EXPECTED_ORIGIN,
        expectedRPID: config.RP_ID,
        requireUserVerification: true,
        credential: { id: c.credential_id, publicKey: Buffer.from(c.public_key, 'base64url'), counter: 0 },
      });
      geverifieerd = v?.verified === true && v?.authenticationInfo?.userVerified === true
        && v?.authenticationInfo?.origin === config.EXPECTED_ORIGIN && v?.authenticationInfo?.rpID === config.RP_ID;
    } catch { geverifieerd = false; }
    if (!geverifieerd) return weiger('ASSERTIE');

    // 3. Credential gelijk aan die van het token: comm = eerste 16 hex van sha256(rawId) (A, index.mjs:907).
    let commUitCredential = null;
    try {
      if (assertie.id === assertie.rawId && assertie.id === c.credential_id) {
        commUitCredential = createHash('sha256').update(Buffer.from(assertie.rawId, 'base64url')).digest('hex').slice(0, 16);
      }
    } catch { commUitCredential = null; }
    if (commUitCredential !== rij.comm) return weiger('CREDENTIAL');

    // 4. A-sessie nog geldig, dezelfde sessie als bij de uitgifte (hash), jong genoeg.
    const sf = sessieOk(c, nu, config.SESSIE_MAX_LEEFTIJD_MS);
    if (sf) return weiger(sf);
    if (c.sessie_hash !== rij.sessie_hash) return weiger('SESSIE_ANDERS');

    // 5. Bewijs (B3-circuit ongewijzigd). De challenge is in stap 1 al verbruikt; de adapter geeft precies één keer
    //    true voor precies die challenge, zodat verifieerBewijs zijn eigen volgorde houdt (verbruik vóór verify).
    let adapterGebruikt = false;
    const verbruikChallenge = async (ch) => {
      if (adapterGebruikt || ch !== challenge) return false;
      adapterGebruikt = true;
      return true;
    };
    const uitkomst = await verifieerBewijs(
      { bewijs: body?.bewijs, publicSignals: body?.publicSignals },
      { challenge, poseidonC: c.poseidon_c, sessie: { poseidonC: c.poseidon_c, status: c.status, aangemaakt: c.aangemaakt } },
      { verbruikChallenge, klok: () => nu, maxLeeftijdMs: config.SESSIE_MAX_LEEFTIJD_MS },
    );
    if (uitkomst?.ok !== true) return weiger(bewijsCode(uitkomst?.reden));   // v3.1 (P4 (6)): was 'BEWIJS_' + reden

    // v2 (H2): de A-sessie opnieuw lezen vlak voor het succes. Dit verkleint het venster tot één procedureaanroep;
    // het sluit het niet helemaal (een uitlog tijdens of na deze laatste lezing kan nog steeds samenvallen met succes).
    const a2 = await db.leesComplete(rij.comm, token, nu);
    if (!Array.isArray(a2) || a2.length !== 1) return weiger('SESSIE_NIET_GELDIG');
    const sf2 = sessieOk(a2[0], nuMs(), config.SESSIE_MAX_LEEFTIJD_MS);
    if (sf2) return weiger(sf2);
    if (a2[0].sessie_hash !== rij.sessie_hash) return weiger('SESSIE_ANDERS');

    // v2 (H6): het succes apart vastleggen; precies één rij, anders fail-closed (voorstel, open).
    if (!(await db.zetGeslaagd(tokenHash, nu))) return weiger('OPSLAG');

    // 6. Alles klopt.
    return { ok: true, data: { ok: true } };
  }

  return { uitgifte, begin, complete };
}
