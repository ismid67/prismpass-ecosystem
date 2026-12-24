// --url-modus voor het offline vectortestproject.
// Controleert een SUN-URL van een reservetag met EXACT dezelfde verifyNfcSun()-bron als run-vectortest.mjs
// (uitsnede uit de sha-gepinde kopie van live P′). Het PASS/FAIL-oordeel komt uitsluitend van verifyNfcSun().
// Alles in dit bestand is lokaal: geen netwerk, geen database, geen tag, geen productie-import.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const hier = dirname(fileURLToPath(import.meta.url));
const BRON = join(hier, 'bron', 'index.mjs.live-75a99102');
const LIB = join(hier, '..', 'prismpass-bplus-nfcsun-NIET-DEPLOYEN', 'node_modules', 'ntag424-nodejs', 'dist');
export const PIN_BRON_SHA256 = '75a9910206e3dea0a45b80cb6a85ccac05abf0679b855fd2e5a7a7cb74635953';
const PIN_LIB = {
  'index.js': '92471f1d95c37958bf155e7c0222c88400a23943c8386dc2d6aa5e4f64ff3fd9',
  'utils/ntag424.js': 'd809d96a441b1308b4f8f4cee9b3366240b0967294193de5d5fca579fbfd09ff',
  'utils/crypto.js': '9fdda635aea22d093c571c986c9e89d60f85cd6da9920269b9184dbcb2a2e928',
};
const sha = (b) => createHash('sha256').update(b).digest('hex');

// Constante mappingtabel URL-parameter -> PrismPass-argument (§6, wordt in een test vastgelegd).
export const PARAM_MAP = Object.freeze({ picc_data: 'piccDataHex', enc: 'encHex', cmac: 'cmacHex' });
// Alleen informatief: beinvloedt verdict, foutcategorie, exitcode en MAC-layout niet.
// Eén plek om aan te passen; de waarde kan later veranderen.
export const VERWACHT_HOST_PAD = Object.freeze({ host: 'tap.prismpass.nl', pad: '/tap' });

// ── verifier laden (uitsnede van de echte code) ─────────────────────────────
const START = 'const SUN_SLEUTEL_VORM';
const EIND = '// Enrollment: eenmalige, sessiegebonden UID-koppeling';
const NULREGEL = "else if (/^0+$/.test(ruw)) fout = 'nul';";
let cache = null;
function bronEnLib() {
  if (cache) return cache;
  const buf = readFileSync(BRON);
  const bronSha = sha(buf);
  let libOk = true;
  for (const [f, h] of Object.entries(PIN_LIB)) { try { if (sha(readFileSync(join(LIB, f))) !== h) libOk = false; } catch { libOk = false; } }
  const match = bronSha === PIN_BRON_SHA256 && libOk;
  const src = buf.toString('utf8');
  const segment = src.slice(src.indexOf(START), src.indexOf(EIND));
  const lib = createRequire(import.meta.url)(join(LIB, 'index.js'));
  cache = { bron8: bronSha.slice(0, 8), match, segment, lib };
  return cache;
}
function laadVerifier(keyHex, zeroToegestaan) {
  const { segment, lib } = bronEnLib();
  const tekst = zeroToegestaan ? segment.replace(NULREGEL, '/* nulcheck uit (alleen testvectoren) */') : segment;
  const f = new Function('decryptPiccData', 'generateSdmSessionKey', 'extractUidAndCounter', 'calculateCmac', 'truncateCmac',
    'process', 'Buffer', 'console', tekst + '\n;return { verifyNfcSun };');
  const stil = { error() {}, log() {} };
  return f(lib.decryptPiccData, lib.generateSdmSessionKey, lib.extractUidAndCounter, lib.calculateCmac, lib.truncateCmac,
    { env: { NFC_SUN_MASTER_KEY_HEX: keyHex } }, Buffer, stil).verifyNfcSun;
}

// ── parsing (strikt) ────────────────────────────────────────────────────────
const HEX = /^[0-9a-fA-F]+$/;
const veiligeNaam = (n) => (/^[A-Za-z0-9_.\-]{1,32}$/.test(n) ? n : 'onleesbare-naam');
export function parseUrl(urlString) {
  const r = { parsed: false, categorie: null, warns: [], hostPadOk: false, piccPresent: false, cmacPresent: false, encPresent: false,
    layout: 'n.v.t.', accepted: [], args: null };
  let u;
  try {
    if (typeof urlString !== 'string' || urlString.trim() === '') throw new Error('leeg');
    u = new URL(urlString.trim());
    if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('protocol');
  } catch { r.categorie = 'URL_PARSE_FAILED'; return r; }
  r.parsed = true;
  r.hostPadOk = u.hostname === VERWACHT_HOST_PAD.host && u.pathname === VERWACHT_HOST_PAD.pad;
  if (u.hash && u.hash !== '#') r.warns.push('fragment genegeerd');
  const query = u.search.startsWith('?') ? u.search.slice(1) : u.search;
  const paren = query === '' ? [] : query.split('&').map((s) => { const i = s.indexOf('='); return i < 0 ? { naam: s, waarde: null } : { naam: s.slice(0, i), waarde: s.slice(i + 1) }; });
  const bekend = Object.keys(PARAM_MAP);
  const tel = (n) => paren.filter((p) => p.naam === n).length;
  r.piccPresent = tel('picc_data') > 0; r.cmacPresent = tel('cmac') > 0; r.encPresent = tel('enc') > 0;
  const layoutFout = () => { r.categorie = 'URL_LAYOUT_UNEXPECTED'; return r; };
  if (bekend.some((n) => tel(n) > 1)) return layoutFout();            // dubbele parameter
  if (!r.piccPresent || !r.cmacPresent) return layoutFout();
  const iCmac = paren.findIndex((p) => p.naam === 'cmac');
  const voor = paren.slice(0, iCmac).map((p) => p.naam);
  const vorm = voor.join(',');
  if (vorm !== 'picc_data' && vorm !== 'picc_data,enc') return layoutFout(); // volgorde/onbekend/enc na cmac
  const na = paren.slice(iCmac + 1);
  for (const p of na) {
    if (bekend.includes(p.naam)) return layoutFout();
    r.warns.push('extra parameter na cmac (naam: ' + veiligeNaam(p.naam) + ')');
  }
  const gebruikt = paren.slice(0, iCmac + 1);
  if (gebruikt.some((p) => p.waarde === null)) return layoutFout();
  const get = (n) => gebruikt.find((p) => p.naam === n);
  if (get('enc') && get('enc').waarde === '') return layoutFout();       // lege enc nooit stil EMPTY
  if (gebruikt.some((p) => p.waarde.includes('%'))) { r.categorie = 'HEX_INVALID'; return r; }
  if (gebruikt.some((p) => !HEX.test(p.waarde))) { r.categorie = 'HEX_INVALID'; return r; }
  const picc = get('picc_data').waarde, cmac = get('cmac').waarde, enc = get('enc') ? get('enc').waarde : null;
  if (picc.length !== 32 || cmac.length !== 16) return layoutFout();
  if (enc !== null && enc.length % 32 !== 0) return layoutFout();         // NXP AN12196 §3.4.3: ENC-data 32*n hex
  r.layout = enc === null ? 'EMPTY' : 'ENC';
  r.accepted = enc === null ? ['picc_data', 'cmac'] : ['picc_data', 'enc', 'cmac'];
  r.args = { piccDataHex: picc, cmacHex: cmac, ...(enc !== null ? { encHex: enc } : {}) };
  return r;
}

// ── verifyUrl ───────────────────────────────────────────────────────────────
function sleutelCheck(keyBuf, allowZeroKey) {
  if (!Buffer.isBuffer(keyBuf) || keyBuf.length !== 16) return false;
  if (!allowZeroKey && keyBuf.every((b) => b === 0)) return false;
  return true;
}
const REDEN_NAAR_CATEGORIE = {
  CMAC_OF_DECRYPT_ONGELDIG: 'PICC_DECRYPT_INVALID',
  PICC_TAG_ONGELDIG: 'PICC_DECRYPT_INVALID',
  CMAC_ONGELDIG: 'CMAC_MISMATCH',
};
export function verifyUrl(urlString, keyBuf, opts = {}) {
  const allowZeroKey = opts.allowZeroKey === true;
  const out = { ...parseUrl(urlString), keyOk: false, bron8: '--------', pinMatch: false, verdict: 'FAIL', uid: null, counter: null, alt: null };
  const stilleFout = console.error; console.error = () => {};
  try {
    out.keyOk = sleutelCheck(keyBuf, allowZeroKey);
    const pin = bronEnLib();
    out.bron8 = pin.bron8; out.pinMatch = pin.match;
    if (out.categorie) return out;
    if (!out.keyOk) { out.categorie = 'KEY_FORMAT_INVALID'; return out; }
    if (!out.pinMatch) { out.categorie = 'VERIFIER_SOURCE_DRIFT'; return out; }
    const keyHex = keyBuf.toString('hex');
    const verify = laadVerifier(keyHex, allowZeroKey);
    const res = verify(out.args);
    if (res.geldig === true) {
      out.verdict = 'PASS'; out.uid = res.uid; out.counter = res.counter;
      return out;
    }
    out.categorie = REDEN_NAAR_CATEGORIE[res.reden] || 'VERIFY_FAILED_UNSPECIFIED';
    // Alleen diagnose: zou de andere layout slagen? (Via dezelfde verifyNfcSun; verandert het oordeel nooit.)
    if (out.args.encHex) {
      const { encHex, ...zonder } = out.args;
      out.alt = verify(zonder).geldig === true ? 'YES' : 'NO';
    } else {
      out.alt = 'NO'; // zonder de enc-bytes is de ENC-layout niet te toetsen
    }
    return out;
  } catch {
    out.verdict = 'FAIL'; out.categorie = 'VERIFY_FAILED_UNSPECIFIED';
    return out;
  } finally { console.error = stilleFout; }
}

// ── uitvoer ────────────────────────────────────────────────────────────────
const yn = (b) => (b ? 'YES' : 'NO');
export function render(r, { showUid = false } = {}) {
  const l = [];
  l.push('URL parsed: ' + yn(r.parsed));
  l.push('picc_data aanwezig: ' + yn(r.piccPresent));
  l.push('cmac aanwezig: ' + yn(r.cmacPresent));
  l.push('enc aanwezig: ' + yn(r.encPresent));
  l.push('gekozen MAC-layout: ' + r.layout);
  l.push('URL-parameters geaccepteerd: ' + (r.accepted.length ? r.accepted.join(', ') : 'geen'));
  l.push('host/pad komt overeen met verwacht (' + VERWACHT_HOST_PAD.host + ' ' + VERWACHT_HOST_PAD.pad + '): ' + yn(r.hostPadOk));
  l.push('key format: ' + (r.keyOk ? 'OK' : 'NOT OK'));
  l.push('verifier-bron: ' + r.bron8 + ' ' + (r.pinMatch ? 'MATCH' : 'DRIFT'));
  l.push('verificatie: ' + r.verdict);
  if (r.verdict === 'PASS') {
    l.push('uid-formaat: 14 hoofdletter-hex ' + yn(/^[0-9A-F]{14}$/.test(r.uid)));
    l.push('uid (gemaskeerd): ' + '•'.repeat(12) + r.uid.slice(-2) + (showUid ? '   (volledig, alleen lokaal: ' + r.uid + ')' : ''));
    l.push('counter: ' + r.counter);
  } else {
    l.push('foutcategorie: ' + r.categorie);
    if (r.alt) l.push('ALT_LAYOUT_WOULD_PASS: ' + r.alt);
  }
  for (const w of r.warns) l.push('WARN: ' + w);
  l.push('OFFLINE — geen netwerk, geen database, geen tag-write, geen productie-import');
  return l;
}
export function exitCode(r) { return r.verdict === 'PASS' ? 0 : (r.categorie === 'URL_PARSE_FAILED' ? 2 : 1); }

// ── veilige foutafhandeling ─────────────────────────────────────────────────
export function installeerVeiligeHandlers() {
  const veilig = () => { process.stdout.write('foutcategorie: VERIFY_FAILED_UNSPECIFIED\nOFFLINE — geen netwerk, geen database, geen tag-write, geen productie-import\n'); process.exit(1); };
  process.on('uncaughtException', veilig);
  process.on('unhandledRejection', veilig);
}

// ── sleutel- en URL-invoer ──────────────────────────────────────────────────
function leesVerborgen(prompt) {
  return new Promise((resolve) => {
    process.stdout.write(prompt);
    process.stdin.setRawMode(true); process.stdin.resume(); process.stdin.setEncoding('utf8');
    let buf = '';
    const onData = (ch) => {
      for (const c of ch) {
        if (c === '\r' || c === '\n') { process.stdin.setRawMode(false); process.stdin.pause(); process.stdin.off('data', onData); process.stdout.write('\n'); return resolve(buf); }
        if (c === '\u0003') { process.stdin.setRawMode(false); process.exit(130); }
        if (c === '\u007f' || c === '\b') buf = buf.slice(0, -1); else buf += c;
      }
    };
    process.stdin.on('data', onData);
  });
}
function gebruiksfout(reden) {
  process.stdout.write('gebruiksfout: ' + reden + '\n');
  process.stdout.write('gebruik: node run-vectortest.mjs --url "<URL>" | --url-env NAAM | --url-stdin   [--show-uid]   (sleutel: env NFC_SUN_TEST_KEY_HEX of verborgen prompt)\n');
  process.exit(2);
}

export async function main(argv) {
  installeerVeiligeHandlers();
  const a = argv.slice();
  let bron = null, urlWaarde = null, showUid = false, aantal = 0;
  for (let i = 0; i < a.length; i++) {
    if (a[i] === '--url') { aantal++; bron = 'arg'; urlWaarde = a[++i]; if (urlWaarde === undefined) gebruiksfout('--url mist een waarde'); }
    else if (a[i] === '--url-env') { aantal++; bron = 'env'; const naam = a[++i]; if (!naam) gebruiksfout('--url-env mist een naam'); urlWaarde = process.env[naam]; delete process.env[naam]; }
    else if (a[i] === '--url-stdin') { aantal++; bron = 'stdin'; }
    else if (a[i] === '--show-uid') showUid = true;
    else gebruiksfout('onbekende optie');
  }
  if (aantal !== 1) gebruiksfout(aantal === 0 ? 'geen URL-bron' : 'precies één URL-bron toegestaan');
  if (bron === 'stdin') {
    if (process.stdin.isTTY) { urlWaarde = await new Promise((res) => { process.stdout.write('URL: '); process.stdin.setEncoding('utf8'); process.stdin.once('data', (d) => { process.stdin.pause(); res(String(d).split(/\r?\n/)[0]); }); }); }
    else urlWaarde = readFileSync(0, 'utf8').split(/\r?\n/)[0];
  }
  if (urlWaarde === undefined || urlWaarde === null || String(urlWaarde).trim() === '') gebruiksfout('lege of ontbrekende URL');

  let ruw = process.env.NFC_SUN_TEST_KEY_HEX;
  delete process.env.NFC_SUN_TEST_KEY_HEX;
  if (ruw === undefined) {
    if (bron === 'stdin' || !process.stdin.isTTY) gebruiksfout('sleutel ontbreekt (zet NFC_SUN_TEST_KEY_HEX of draai in een terminal)');
    ruw = await leesVerborgen('Testsleutel (32 hex, wordt niet getoond): ');
  }
  const k = String(ruw).trim();
  const keyBuf = /^[0-9a-fA-F]{32}$/.test(k) ? Buffer.from(k, 'hex') : null;
  ruw = null;
  const r = verifyUrl(urlWaarde, keyBuf, { allowZeroKey: false });
  for (const regel of render(r, { showUid })) process.stdout.write(regel + '\n');
  process.exit(exitCode(r));
}
