// Eenmalige challenge-opslag voor 18+ in het geheugen.
// challenge = base64url(sha256(nonce || formulierhash)), nonce 32 bytes uit crypto.randomBytes; het veldelement is de
// 253-bit-omzetting daarvan (zelfde als W). Bewaard per open challenge: alleen sha256(challenge) als sleutel en
// { formulierhash, verloopt }. De nonce en de challenge zelf worden niet bewaard. Verbruik = verwijderen;
// verlopen items worden opgeruimd bij elke aanroep. Tijd in ms via de aanroeper (injecteerbare klok).
import { randomBytes, createHash } from 'node:crypto';

export const GELDIGHEID_MS = 120 * 1000;   // zoals de B-stub: 120 s
const sha = (b) => createHash('sha256').update(b).digest();
const hashVan = (c) => createHash('sha256').update(c, 'ascii').digest('hex');
const CHALLENGE = /^[A-Za-z0-9_-]{43}$/;
const FORMULIERHASH = /^[0-9a-f]{64}$/;

// Het formulier is in deze ronde één vaste tekst: de claim met de drempel.
export const formulierTekst = (drempel) => JSON.stringify({ claim: 'age_by_birth_year_18', drempel });
export const formulierHash = (tekst) => createHash('sha256').update(tekst, 'utf8').digest('hex');

export function maakChallengeOpslag() {
  const open = new Map();   // sha256(challenge) -> { formulierhash, verloopt }
  const ruimOp = (nu) => { for (const [k, v] of open) if (!(v.verloopt > nu)) open.delete(k); };

  function maakChallenge(nu, formulierhash) {
    if (!Number.isSafeInteger(nu) || nu < 0 || typeof formulierhash !== 'string' || !FORMULIERHASH.test(formulierhash)) {
      throw new Error('INVOERFOUT');
    }
    ruimOp(nu);
    const nonce = randomBytes(32);
    const challenge = sha(Buffer.concat([nonce, Buffer.from(formulierhash, 'hex')])).toString('base64url');
    open.set(hashVan(challenge), { formulierhash, verloopt: nu + GELDIGHEID_MS });
    return challenge;
  }

  // true alleen als de challenge open is, niet verlopen, en bij de verwachte formulierhash hoort.
  // Een bekende challenge wordt altijd verbruikt, ook als hij verlopen is of het formulier niet klopt.
  function verbruikChallenge(challenge, nu, verwachteFormulierhash) {
    if (typeof challenge !== 'string' || !CHALLENGE.test(challenge) || !Number.isSafeInteger(nu)) return false;
    const h = hashVan(challenge);
    const item = open.get(h);
    ruimOp(nu);
    if (item === undefined) return false;
    open.delete(h);
    return item.verloopt > nu && item.formulierhash === verwachteFormulierhash;
  }

  // Alleen voor L02: een kopie van wat er in het geheugen staat (hash van challenge, formulierhash, verloopt).
  const dump = () => [...open.entries()].map(([k, v]) => ({ sleutel: k, ...v }));
  return { maakChallenge, verbruikChallenge, ruimOp, aantalOpen: () => open.size, dump };
}
