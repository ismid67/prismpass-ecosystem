// Inschrijfroute op tap.prismpass.nl.
// Ontwerp: §4 (staatmachine), §5 (tabel, atomaire operaties), §6 (binding), §8 (foutmodel).
// Tijdcontrole: ontwerp v5 (kern, PTP uit) met bouwopdracht v4 X1–X8.
//
// Invarianten:
// - lock-volgorde nfc_tag_claim -> credentials; nooit sessions, nooit nonces; per transactie hooguit één claimrij.
// - geen schrijfactie op sessions; een nieuw credential is altijd vrijgegeven=0.
// - B8: extern één weigerpagina (vaste bytes, status 403); alleen de cookiehouder ziet fasen.
// - L2: de route draait vóór PrismWall en logt alleen een vaste categorie; nooit querystring,
//   uid, picc_data/enc/cmac, cookie, binding_hash of comm. Bij DB-fouten alleen err.code.
// - B7 = (b): een tik op een gebonden tag werkt beide counters bij, alles of niets, alleen als de counter
//   strikt hoger is dan beide opgeslagen counters.
// - B12: twee klokken. De DB-klok (UNIX_TIMESTAMP(NOW(3))*1000, ná de rijlock) en de monotone
//   klok van dit proces (process.hrtime.bigint()). Binden (I-1) vraagt beide geldig plus een registratie in het
//   geheugen en de route-lock; overname door een ander apparaat (I-2) vraagt beide verlopen. Bij twijfel: weigeren.
// - B13: geen tagwissel tijdens een reservering (T-12 niet gebouwd).
// - B14: het passkey-endpoint doet INSERT zonder ON DUPLICATE KEY UPDATE.
// - één Node-proces, afgedwongen met GET_LOCK op een eigen verbinding met keepalive; na lockverlies blijft de
//   route uit tot de app opnieuw start (geen herverwerven, X1). Logregels van de tijdcontrole na het antwoord (X5).
// A-pad:
// - D4: passkey-begin maakt N1 (tag_id) en wprf_salt server-side; passkey-complete legt C = Poseidon(W, N1)
//   write-once vast in dezelfde INSERT, in hetzelfde cookiegebonden verzoek. Geen of ongeldige C: geen rij (fail-closed).
//   De server ziet W en de PRF-uitkomst nooit; N1 en de salt komen uit de eigen challenge-ingang, niet van de client.
// - Login-tik: een tik op een gebonden tag met een wachtende login-nonce bevestigt de login via index.mjs
//   (accepteerNfcSunTap + bevestigNonceLogin, lock-volgorde: sessions -> nfc_tag_claim -> credentials -> nonces
//   -> padregistratie). Dit bestand opent zelf geen transactie op sessions/nonces. Zonder wachtende nonce blijft het
//   gedrag byte-gelijk aan B7 = (b). Verbreding van B7(iii) ("geen schrijfactie op sessions").
import crypto from 'crypto';
import cluster from 'node:cluster';
import express from 'express';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import { generateRegistrationOptions, verifyRegistrationResponse } from '@simplewebauthn/server';
import { parseUrl } from './url-modus.mjs';

const hier = dirname(fileURLToPath(import.meta.url));

export const TAP_HOST = 'tap.prismpass.nl';
export const TAP_ORIGIN = 'https://tap.prismpass.nl';
export const COOKIE_NAAM = '__Host-pp_insch';
export const RESERVERING_MS = 120000;           // B4: startwaarde, één serverconstante
const COOKIE_MAX_AGE_S = RESERVERING_MS / 1000 + 60;
const SWEEP_INTERVAL_MS = 60000;
const SWEEP_MARGE_MS = 60000;
const SWEEP_LIMIT = 500;
const MAX_URL_LENGTE = 512;
const CHALLENGE_MS = RESERVERING_MS;
// Tijdcontrole (ontwerp v5 §4 en §8; waarden uit de bouwopdracht v4 X2–X4):
const REG_MARGE_MS = 30000;      // B: een registratie wordt uiterlijk RESERVERING_MS + REG_MARGE_MS monotoon na monoStart opgeruimd
const REG_BOVENGRENS = 1000;     // B: harde bovengrens op het aantal registraties (v5 D4, fail-closed, nooit verdringen)
const LOCK_NAAM_VAST = 'prismpass_tap_route';   // e1: alleen nog om te weigeren; nooit als terugval
// e1: de locknaam komt uit TAP_ROUTE_LOCK_NAME, gelezen in startTijdcontrole. Eis: 32 tot 64 tekens uit [A-Za-z0-9_-]
// (MySQL staat hooguit 64 toe), minstens 16 verschillende tekens, niet de vaste naam. Anders route uit, geen terugval.
const LOCK_NAAM_VORM = /^[A-Za-z0-9_-]{32,64}$/;
let LOCK_NAAM = null;
function leesLockNaam() {
  const v = process.env.TAP_ROUTE_LOCK_NAME;
  if (typeof v !== 'string' || !LOCK_NAAM_VORM.test(v) || v === LOCK_NAAM_VAST || new Set(v).size < 16) return null;
  return v;
}
const KEEPALIVE_MAX_MS = 60000;  // B (X2): keepalive-interval = min(60 000, wait_timeout/3 van de lockverbinding)
const KEEPALIVE_MIN_MS = 3000;   // B (X2): is wait_timeout/3 kleiner, dan start de route niet
const OPSTART_POGINGEN = 5;      // B (X3): GET_LOCK bij het opstarten, hooguit 5 pogingen
const OPSTART_PAUZE_MS = 2000;   // B (X3): 2 000 ms tussen de pogingen; dit is geen herverwerven na verlies
const UID_REF_TAG = Buffer.from('PrismPass-nfc-uid-ref-v1', 'ascii');
const COOKIE_WAARDE = /^[A-Za-z0-9_-]{43}$/;      // base64url van 32 bytes
const NU_MS = 'CAST(UNIX_TIMESTAMP(NOW(3)) * 1000 AS SIGNED)';
// NOW(3) is de starttijd van het statement. Wacht een FOR UPDATE op een lock, dan is NOW(3) in dát statement
// ouder dan de lock. Beslissingen onder een rijlock lezen de DB-klok daarom in een eigen statement ná de lock.
async function nuNaLock(conn) {
  const [[r]] = await conn.execute(`SELECT ${NU_MS} AS nu_ms`);
  return Number(r.nu_ms);
}

const WEIGERPAGINA = readFileSync(join(hier, 'weigering.html'));
const PAGINA_INSCHRIJVEN = readFileSync(join(hier, 'inschrijven.html'));
const PAGINA_KLAAR = readFileSync(join(hier, 'inschrijven-klaar.html'));
const SCRIPT_INSCHRIJVEN = readFileSync(join(hier, 'inschrijven.js'));
// A-pad: vaste pagina na een geslaagde login-tik (neutraal, 200; onderscheidbaar van de 403-weigerpagina) en de
// gedeelde crypto-kern (byte-gelijk aan de live public/webauthn-crypto.js) voor de PRF-stap van D4.
const PAGINA_TIK_OK = readFileSync(join(hier, 'tik-ontvangen.html'));
const SCRIPT_WEBAUTHN_CRYPTO = readFileSync(join(hier, 'webauthn-crypto.js'));
// D4: C is een decimaal veldelement van BN254 (zelfde modulus als POS_R in webauthn-crypto.js; regex als
// POSEIDON_C_REGEX in index.mjs).
const C_VORM = /^[0-9]{1,80}$/;
const VELD_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
function geldigeC(c) {
  if (typeof c !== 'string' || !C_VORM.test(c)) return false;
  try { return BigInt(c) < VELD_R; } catch { return false; }
}

const VAST = { 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer', 'X-Content-Type-Options': 'nosniff' };
const CSP = "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
// Tikpagina (keuze 1): alleen tik-ontvangen.html krijgt de sha256 van zijn ene inline script in
// script-src, bij het opstarten berekend uit het ingelezen bestand. Niet precies één <script>: de oude CSP (het
// script draait dan niet, de pagina blijft staan); de app start altijd.
const TIK_OK_SCRIPTS = [...PAGINA_TIK_OK.toString('utf8').matchAll(/<script>([\s\S]*?)<\/script>/g)];
const CSP_TIK_OK = TIK_OK_SCRIPTS.length !== 1 ? CSP : CSP.replace("script-src 'self'",
  "script-src 'self' 'sha256-" + crypto.createHash('sha256').update(TIK_OK_SCRIPTS[0][1], 'utf8').digest('base64') + "'");

function categorie(c) { console.log('[tap] ' + c); }

function weiger(res) {
  res.writeHead(403, { ...VAST, 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': WEIGERPAGINA.length });
  res.end(WEIGERPAGINA);
}
function nietGevonden(res) {
  res.writeHead(404, { ...VAST, 'Content-Length': 0 });
  res.end();
}
function doorsturen(res, locatie, setCookie) {
  const h = { ...VAST, Location: locatie, 'Content-Length': 0 };
  if (setCookie) h['Set-Cookie'] = setCookie;
  res.writeHead(303, h);
  res.end();
}
function apiFout(res) {
  const b = Buffer.from('{"fout":"TAP_GEWEIGERD"}');
  res.writeHead(403, { ...VAST, 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': b.length });
  res.end(b);
}
function json(res, status, obj) {
  const b = Buffer.from(JSON.stringify(obj));
  res.writeHead(status, { ...VAST, 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': b.length });
  res.end(b);
}
function pagina(res, buf, type, csp = CSP, setCookie = null) {
  const h = { ...VAST, 'Content-Type': type, 'Content-Length': buf.length, 'Content-Security-Policy': csp };
  if (setCookie) h['Set-Cookie'] = setCookie;
  res.writeHead(200, h);
  res.end(buf);
}

const zetCookie = (waarde) => `${COOKIE_NAAM}=${waarde}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${COOKIE_MAX_AGE_S}`;
const wisCookie = () => `${COOKIE_NAAM}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0`;

// De cookie telt alleen als hij precies één keer voorkomt en de vaste vorm heeft; anders: geen cookie.
function leesCookie(req) {
  const kop = req.headers.cookie;
  if (typeof kop !== 'string') return null;
  const treffers = kop.split(';').map((s) => s.trim()).filter((s) => s.startsWith(COOKIE_NAAM + '='));
  if (treffers.length !== 1) return null;
  const waarde = treffers[0].slice(COOKIE_NAAM.length + 1);
  return COOKIE_WAARDE.test(waarde) ? waarde : null;
}

// Login cookie: set by the main host after a successful passkey step, sent by the browser to /tap on this host.
// Setting and clearing must use the same name, domain and path. The value is made and compared in index.mjs.
const LOGIN_COOKIE_NAAM = '__Secure-pp_login';
const LOGIN_COOKIE_VORM = /^[0-9a-f]{64}$/;
const LOGIN_COOKIE_KENMERKEN = 'Domain=prismpass.nl; Path=/tap; Secure; HttpOnly; SameSite=Lax';
const LOGIN_COOKIE_MAX_AGE_S = 180;
export const zetLoginCookie = (waarde) =>
  `${LOGIN_COOKIE_NAAM}=${waarde}; ${LOGIN_COOKIE_KENMERKEN}; Max-Age=${LOGIN_COOKIE_MAX_AGE_S}`;
const wisLoginCookie = () => `${LOGIN_COOKIE_NAAM}=; ${LOGIN_COOKIE_KENMERKEN}; Max-Age=0`;
// uitkomst 'geen' (no cookie), 'vorm' (more than one, or not 64 hex characters), or null with the value to compare.
function leesLoginCookie(req) {
  const kop = req.headers.cookie;
  if (typeof kop !== 'string') return { uitkomst: 'geen', waarde: null };
  const treffers = kop.split(';').map((s) => s.trim()).filter((s) => s.startsWith(LOGIN_COOKIE_NAAM + '='));
  if (treffers.length === 0) return { uitkomst: 'geen', waarde: null };
  const waarde = treffers[0].slice(LOGIN_COOKIE_NAAM.length + 1);
  if (treffers.length !== 1 || !LOGIN_COOKIE_VORM.test(waarde)) return { uitkomst: 'vorm', waarde: null };
  return { uitkomst: null, waarde };
}
const sha256 = (b) => crypto.createHash('sha256').update(b).digest();
const bindingHash = (geheim) => sha256(Buffer.from(geheim, 'ascii'));
export function uidRef(uidHex) {
  return sha256(Buffer.concat([UID_REF_TAG, Buffer.from([0x00]), Buffer.from(uidHex.toUpperCase(), 'ascii')]));
}
// comm van een nieuw account (T-3): de eerste 16 hextekens van SHA-256(credential-ID). Geëxporteerd zodat de
// testfixture exact dezelfde afleiding gebruikt als de route.
export function commUitCredentialId(credIDBuffer) {
  return crypto.createHash('sha256').update(credIDBuffer).digest('hex').slice(0, 16);
}
function zelfdeBinding(a, b) {
  if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b) || a.length !== 32 || b.length !== 32) return false;
  return crypto.timingSafeEqual(a, b);
}
function pad(req) {
  const u = req.url || '';
  const i = u.indexOf('?');
  return i < 0 ? u : u.slice(0, i);
}

const API_PADEN = new Set(['/api/inschrijving/passkey-begin', '/api/inschrijving/passkey-complete',
  '/api/inschrijving/annuleer', '/api/inschrijving/status']);
const PAGINA_PADEN = new Set(['/inschrijven', '/inschrijven/klaar', '/inschrijven.js', '/webauthn-crypto.js']);
function isRoutePad(p) {
  const l = p.toLowerCase();
  return l === '/tap' || PAGINA_PADEN.has(l) || l.startsWith('/api/inschrijving/') || l === '/api/inschrijving';
}

// ── Tijdcontrole: monotone klok, route-lock, registraties, logregels (ontwerp v5 §2, §4, §7, §8) ─────────────
const NS_PER_MS = 1000000n;
const monoNu = () => process.hrtime.bigint();
const msNs = (ms) => BigInt(ms) * NS_PER_MS;
const PROCES_START = monoNu();

// Toestand van de route in dit proces. De route staat pas aan als de lock is verkregen (§4); na lockverlies blijft
// hij uit tot de app opnieuw start (X1). uitCategorie is de reden waarmee een weigering dan wordt gelogd.
const route = { aan: false, uitCategorie: 'LOCK_NIET_VERKREGEN', lockConn: null, lockConnId: null,
  lockEpoch: 0, epochStart: monoNu(), keepalive: null };

// Registraties (v5 §8): sleutel (uid_ref, binding_hash); per sleutel één ingang per gereserveerd_ms, zodat een
// nieuwe poging (ook een herstart door de houder) een bestaande ingang nooit overschrijft (v3 §7.1, D4).
const registraties = new Map();   // 'uidref-hex:bh-hex' -> Map(gereserveerdMs -> { gereserveerdMs, monoStart, lockEpoch })
let aantalRegistraties = 0;
const regSleutel = (ref, bh) => ref.toString('hex') + ':' + bh.toString('hex');
function regZoek(ref, bh, gereserveerdMs) {
  if (!Buffer.isBuffer(ref) || !Buffer.isBuffer(bh) || gereserveerdMs === null || gereserveerdMs === undefined) return null;
  const m = registraties.get(regSleutel(ref, bh));
  const r = m ? m.get(Number(gereserveerdMs)) : null;
  return r && r.lockEpoch === route.lockEpoch ? r : null;
}
// Geeft false als de bovengrens bereikt is; dan wordt niets geschreven en niets verdrongen.
function regZet(ref, bh, gereserveerdMs, monoStart) {
  const s = regSleutel(ref, bh);
  let m = registraties.get(s);
  if (m && m.has(gereserveerdMs)) return true;      // zelfde ingang bestaat al: nooit overschrijven
  if (aantalRegistraties >= REG_BOVENGRENS) return false;
  if (!m) { m = new Map(); registraties.set(s, m); }
  m.set(gereserveerdMs, { gereserveerdMs, monoStart, lockEpoch: route.lockEpoch });
  aantalRegistraties++;
  return true;
}
function regWisSleutel(s) {
  const m = registraties.get(s);
  if (m) { aantalRegistraties -= m.size; registraties.delete(s); }
}
function regWis(ref, bh) { regWisSleutel(regSleutel(ref, bh)); }
function regWisBinding(bh) {
  const eind = ':' + bh.toString('hex');
  for (const s of [...registraties.keys()]) if (s.endsWith(eind)) regWisSleutel(s);
}
// Opruimen op de monotone klok (v5 §8): uiterlijk RESERVERING_MS + REG_MARGE_MS na monoStart, of uit een oude epoch.
function regOpruimen() {
  const grens = monoNu() - msNs(RESERVERING_MS + REG_MARGE_MS);
  for (const [s, m] of registraties) {
    for (const [g, r] of m) if (r.monoStart <= grens || r.lockEpoch !== route.lockEpoch) { m.delete(g); aantalRegistraties--; }
    if (m.size === 0) registraties.delete(s);
  }
}
function regAllesWissen() { registraties.clear(); aantalRegistraties = 0; }

// Logregels van de tijdcontrole (v5 §7.2, §7.3): één regel, vast voorvoegsel, JSON met alleen vaste of
// proceseigen velden; nooit invoer van buitenaf. Een mislukte schrijfactie verandert niets (v5 §7.4).
const STORING = new Set(['TIJD_DB_MONO_AFWIJKING', 'TIJD_DB_ONLEESBAAR', 'LOCK_VERLOREN', 'LOCK_NIET_VERKREGEN',
  'CLUSTER_WORKER', 'REG_GRENS', 'PTP_MODULE_ONBESCHIKBAAR']);
function schrijfTijdregel(storing, tekst) { (storing ? console.error : console.log)(tekst); }
function tijdLog(cat, extra) {
  try {
    const regel = { tijd: new Date().toISOString(), uptimeMs: Number((monoNu() - PROCES_START) / NS_PER_MS),
      categorie: cat, pid: process.pid, lockEpoch: route.lockEpoch, ...extra };
    schrijfTijdregel(STORING.has(cat), '[tap-tijd] ' + JSON.stringify(regel));
  } catch { /* v5 §7.4: de beslissing is al genomen en verstuurd */ }
}
// X5: na het antwoord, buiten elke transactie en rijlock.
function naAntwoord(cat, extra) { setImmediate(() => tijdLog(cat, extra)); }

function routeUit(cat, extra) {
  route.aan = false;
  route.uitCategorie = cat;
  naAntwoord(cat, { aanleiding: 'gebeurtenis', ...extra });
}
// §4/X1: lockverlies. Route uit, registraties wissen, lockEpoch ophogen; niet opnieuw verwerven.
function lockVerloren(reden) {
  if (!route.aan) return;
  route.aan = false;
  route.uitCategorie = 'LOCK_VERLOREN';
  if (route.keepalive) { clearInterval(route.keepalive); route.keepalive = null; }
  regAllesWissen();
  route.lockEpoch++;
  route.epochStart = monoNu();
  const c = route.lockConn;
  route.lockConn = null;
  route.lockConnId = null;
  try { if (c) c.destroy(); } catch { /* verbinding al weg */ }
  naAntwoord('LOCK_VERLOREN', { aanleiding: 'gebeurtenis', reden });
}
// D3: synchrone controle bij elke beslissing, op de verbinding van de beslissing zelf.
async function lockBevestigd(conn) {
  if (!route.aan || route.lockConnId === null) return false;
  const [[r]] = await conn.query('SELECT IS_USED_LOCK(?) AS c', [LOCK_NAAM]);
  return r.c !== null && Number(r.c) === route.lockConnId;
}
const slaap = (ms) => new Promise((r) => setTimeout(r, ms));
async function startTijdcontrole(deps) {
  const modus = process.env.TIJDCONTROLE_MODUS === undefined ? 'kern' : process.env.TIJDCONTROLE_MODUS;
  if (cluster.isWorker) return routeUit('CLUSTER_WORKER', {});
  // v5 §6: alleen 'kern' is gebouwd. Elke andere waarde: route uit, nooit stil terugvallen op 'kern'.
  if (modus !== 'kern') return routeUit('PTP_MODULE_ONBESCHIKBAAR', { modus: modus === 'kern+ptp' ? 'kern+ptp' : 'onbekend' });
  LOCK_NAAM = leesLockNaam();
  if (LOCK_NAAM === null) return routeUit('LOCK_NIET_VERKREGEN', { reden: 'locknaam' });   // e1: fail-closed, naam niet in de log
  let conn = null;
  try {
    const pool = await deps.getDb();
    if (!pool) return routeUit('LOCK_NIET_VERKREGEN', { reden: 'db' });
    conn = await pool.getConnection();
    const [[w]] = await conn.query('SELECT @@session.wait_timeout AS wt, CONNECTION_ID() AS id');
    const derde = Math.floor(Number(w.wt) * 1000 / 3);
    if (!(derde >= KEEPALIVE_MIN_MS)) { conn.release(); conn = null; return routeUit('LOCK_NIET_VERKREGEN', { reden: 'wait_timeout' }); }
    const interval = Math.min(KEEPALIVE_MAX_MS, derde);
    for (let poging = 1; poging <= OPSTART_POGINGEN; poging++) {
      const [[g]] = await conn.query('SELECT GET_LOCK(?, 0) AS g', [LOCK_NAAM]);
      if (Number(g.g) === 1) {
        const lockConn = conn; conn = null;           // nooit teruggeven aan de pool: de lock hoort bij deze sessie
        route.lockConn = lockConn;
        route.lockConnId = Number(w.id);
        route.lockEpoch++;
        route.epochStart = monoNu();
        regAllesWissen();
        const keepalive = async () => { try { await lockConn.query('SELECT 1'); } catch { lockVerloren('keepalive'); } };
        route.keepalive = setInterval(keepalive, interval);
        route.keepalive.unref();
        lockConn.connection.once('error', () => lockVerloren('verbinding'));
        lockConn.connection.once('end', () => lockVerloren('verbinding'));
        route.aan = true;
        naAntwoord('MODUS_START', { aanleiding: 'gebeurtenis', modus: 'kern', keepaliveMs: interval });
        return;
      }
      if (poging < OPSTART_POGINGEN) await slaap(OPSTART_PAUZE_MS);
    }
    conn.release(); conn = null;
    return routeUit('LOCK_NIET_VERKREGEN', { reden: 'lock_bezet' });
  } catch {
    try { if (conn) conn.destroy(); } catch { /* al weg */ }
    return routeUit('LOCK_NIET_VERKREGEN', { reden: 'db' });
  }
}

// I-1 (v5 §2.2): binden of een passkey vastleggen voor de vergrendelde rij R. (a) is al bevestigd door de aanroeper.
// Uitkomst: ok, of de categorie waarmee geweigerd wordt (null = gewoon verlopen volgens beide klokken).
function toetsI1(ref, rij, nu, mono) {
  const g = rij.gereserveerd_ms === null ? null : Number(rij.gereserveerd_ms);
  const v = rij.verloopt_ms === null ? null : Number(rij.verloopt_ms);
  const dbOk = g !== null && v !== null && g <= nu && nu < v;                       // (c)
  const reg = regZoek(ref, rij.binding_hash, g);                                    // (b)
  if (!reg) return { ok: false, cat: dbOk ? 'REG_ONTBREEKT' : null };
  const monoOk = mono - reg.monoStart < msNs(RESERVERING_MS);                       // (d)
  if (dbOk && monoOk) return { ok: true, cat: null };
  return { ok: false, cat: dbOk !== monoOk ? 'TIJD_DB_MONO_AFWIJKING' : null };
}
// I-2 (v5 §2.3): mag een ander apparaat (of de sweep) de rij overnemen? Beide klokken moeten verlopen zijn.
function toetsI2(ref, rij, nu, mono) {
  const v = rij.verloopt_ms === null ? null : Number(rij.verloopt_ms);
  const g = rij.gereserveerd_ms === null ? null : Number(rij.gereserveerd_ms);
  const dbVerlopen = v !== null && nu >= v;
  const reg = regZoek(ref, rij.binding_hash, g);
  if (reg) {
    const monoVerlopen = mono - reg.monoStart >= msNs(RESERVERING_MS);
    if (dbVerlopen && monoVerlopen) return { ok: true, cat: null };
    return { ok: false, cat: dbVerlopen !== monoVerlopen ? 'TIJD_DB_MONO_AFWIJKING' : null };
  }
  if (!dbVerlopen) return { ok: false, cat: null };
  const epochOud = mono - route.epochStart >= msNs(RESERVERING_MS);                // zonder registratie
  return { ok: epochOud, cat: epochOud ? null : 'REG_ONTBREEKT' };
}

// ── /tap ────────────────────────────────────────────────────────────────────
async function verwerkTap(req, res, deps) {
  if (req.method !== 'GET') { categorie('tap.geweigerd.parse'); return weiger(res); }
  const ruw = req.url || '';
  if (ruw.length > MAX_URL_LENGTE || pad(req) !== '/tap') { categorie('tap.geweigerd.parse'); return weiger(res); }
  // F3/F14: strikt valideren vóór verifyNfcSun(); geen extra parameters (strenger dan parseUrl zelf).
  const p = parseUrl('https://' + TAP_HOST + ruw);
  if (!p.args || p.warns.length !== 0) { categorie('tap.geweigerd.parse'); return weiger(res); }
  let sun;
  try { sun = deps.verifyNfcSun(p.args); } catch { sun = null; }
  if (!sun || sun.geldig !== true) { categorie('tap.geweigerd.sun'); return weiger(res); }

  // A-pad: dezelfde niet-vergrendelende lezing na elke geldige SUN (gelijke kosten voor alle categorieën, ST15).
  // Alleen een gebonden tag met een wachtende login-nonce en een actieve route gaat naar het loginpad.
  let loginWacht = false;
  if (typeof deps.wachtendeLogin === 'function') {
    try { loginWacht = (await deps.wachtendeLogin(sun.uid)) === true; } catch { loginWacht = false; }
  }
  if (loginWacht && route.aan) return verwerkLoginTik(req, res, deps, sun, p.args);

  const c = sun.counter;
  const ref = uidRef(sun.uid);
  const geheim = leesCookie(req);
  const h = geheim ? bindingHash(geheim) : null;

  const pool = await deps.getDb();
  if (!pool) { categorie('tap.fout.db'); return weiger(res); }

  let conn = null;
  let kapot = false;
  let na = null;                                         // logregel van de tijdcontrole, pas na het antwoord (X5)
  try {
    // B13: heeft deze cookie een actieve reservering op een ándere tag? Niet-vergrendelende lezing,
    // buiten de transactie, zodat de transactie hieronder hooguit één claimrij raakt.
    let andereTag = false;
    if (h) {
      const [r] = await pool.execute(
        `SELECT 1 FROM nfc_tag_claim WHERE binding_hash = ? AND status = 'gereserveerd' AND verloopt_ms > ${NU_MS} AND uid_ref <> ? LIMIT 1`,
        [h, ref]);
      andereTag = r.length > 0;
    }
    // Stap 0 (ontwerp §5.3): rij garanderen, idempotent, buiten de transactie. Niet als de route uit staat (niets schrijven).
    if (route.aan) await pool.execute('INSERT INTO nfc_tag_claim (uid_ref) VALUES (?) ON DUPLICATE KEY UPDATE uid_ref = uid_ref', [ref]);

    conn = await pool.getConnection();
    await conn.beginTransaction();
    const [rijen] = await conn.execute(
      `SELECT hoogste_counter, status, binding_hash, baseline_counter, comm, gereserveerd_ms, verloopt_ms
         FROM nfc_tag_claim WHERE uid_ref = ? FOR UPDATE`, [ref]);
    const mono = monoNu();                                // monoStart-kandidaat: direct ná de rijlock, vóór nuNaLock (v5 §8)
    // (a) route-lock, synchroon op deze verbinding (D3). Staat de route uit of is de lock weg: niets schrijven.
    const lockOk = await lockBevestigd(conn);
    if (!lockOk) {
      await conn.rollback();
      if (route.aan) lockVerloren('controle');
      categorie('tap.geweigerd.tijd');
      weiger(res);
      na = { cat: route.uitCategorie, extra: { aanleiding: 'weigering', pad: 'tap' } };
      return;
    }
    if (rijen.length !== 1) { await conn.rollback(); categorie('tap.fout.db'); return weiger(res); }
    const rij = rijen[0];
    const nu = await nuNaLock(conn);
    const hwm = rij.hoogste_counter === null ? null : Number(rij.hoogste_counter);
    const gereserveerd = rij.status === 'gereserveerd' && Buffer.isBuffer(rij.binding_hash);
    const eigenCookie = gereserveerd && h !== null && zelfdeBinding(rij.binding_hash, h);
    // Alleen voor de houderdoorsturing bij een replay en voor B13 (geen overname): DB-klok zoals voorheen.
    const eigen = eigenCookie && Number.isFinite(nu) && rij.verloopt_ms !== null && Number(rij.verloopt_ms) > nu;

    // T-10: replay of herladen. Nooit een mutatie.
    if (hwm !== null && c <= hwm) {
      await conn.rollback();
      if (eigen && rij.baseline_counter !== null && c >= Number(rij.baseline_counter)) {
        categorie('tap.replay.houder');
        return doorsturen(res, '/inschrijven');
      }
      categorie('tap.replay');
      return weiger(res);
    }

    // DB-klok onleesbaar of onbruikbaar: weigeren; de tik is wel verbruikt (alleen de hwm omhoog, zoals bij bezet).
    if (!Number.isFinite(nu)) {
      await conn.execute('UPDATE nfc_tag_claim SET hoogste_counter = ? WHERE uid_ref = ?', [c, ref]);
      await conn.commit();
      categorie('tap.geweigerd.tijd');
      weiger(res);
      na = { cat: 'TIJD_DB_ONLEESBAAR', extra: { aanleiding: 'weigering', pad: 'tap' } };
      return;
    }

    // Gebonden? Bron van waarheid is credentials (lock-volgorde: na de claimrij).
    const [gebonden] = await conn.execute('SELECT commitment FROM credentials WHERE nfc_uid = ?', [sun.uid]);
    if (gebonden.length === 1) {
      // T-9 met B7 = (b).
      const commitment = gebonden[0].commitment;
      const [cred] = await conn.execute(
        'SELECT nfc_uid, nfc_last_counter FROM credentials WHERE commitment = ? FOR UPDATE', [commitment]);
      if (cred.length !== 1 || cred[0].nfc_uid !== sun.uid) {
        await conn.rollback(); categorie('tap.fout.race'); return weiger(res);
      }
      const last = cred[0].nfc_last_counter === null ? null : Number(cred[0].nfc_last_counter);
      // (iv)/(vii): alleen schrijven bij een counter strikt hoger dan beide opgeslagen counters.
      if (last !== null && c <= last) {
        await conn.rollback(); categorie('tap.geweigerd.gebonden'); return weiger(res);
      }
      // (ii)/(vi): beide updates in één transactie; bij een fout volledige rollback (catch hieronder).
      await conn.execute('UPDATE nfc_tag_claim SET hoogste_counter = ? WHERE uid_ref = ?', [c, ref]);
      const [u] = await conn.execute(
        'UPDATE credentials SET nfc_last_counter = ? WHERE commitment = ? AND nfc_uid = ?', [c, commitment, sun.uid]);
      if (u.affectedRows !== 1) { await conn.rollback(); categorie('tap.fout.race'); return weiger(res); }
      await conn.commit();
      categorie('tap.geweigerd.gebonden');
      return weiger(res);
    }

    // B13: actieve reservering van deze cookie op een andere tag. De SUN is verbruikt.
    if (andereTag && !eigen) {
      await conn.execute('UPDATE nfc_tag_claim SET hoogste_counter = ? WHERE uid_ref = ?', [c, ref]);
      await conn.commit();
      categorie('tap.geweigerd.wissel');
      return weiger(res);
    }

    // T-8: gereserveerd door een andere (of geen) cookie. Overname alleen als I-2 geldt (beide klokken verlopen).
    if (gereserveerd && !eigenCookie) {
      const i2 = toetsI2(ref, rij, nu, mono);
      if (!i2.ok) {
        await conn.execute('UPDATE nfc_tag_claim SET hoogste_counter = ? WHERE uid_ref = ?', [c, ref]);
        await conn.commit();
        categorie('tap.geweigerd.bezet');
        weiger(res);
        if (i2.cat) na = { cat: i2.cat, extra: { aanleiding: 'weigering', pad: 'tap' } };
        return;
      }
      // I-2 geldt: verder als T-1 (nieuwe reservering voor deze cookie).
    }

    if (eigenCookie) {
      const i1 = toetsI1(ref, rij, nu, mono);
      if (i1.ok && rij.comm === null) {
        // T-2 / T-5: herstart door dezelfde cookie in fase A0. Nieuwe registratie-ingang; de oude blijft staan.
        if (!regZet(ref, rij.binding_hash, nu, mono)) {
          await conn.execute('UPDATE nfc_tag_claim SET hoogste_counter = ? WHERE uid_ref = ?', [c, ref]);
          await conn.commit();
          categorie('tap.geweigerd.tijd');
          weiger(res);
          na = { cat: 'REG_GRENS', extra: { aanleiding: 'weigering', pad: 'tap' } };
          return;
        }
        await conn.execute(
          `UPDATE nfc_tag_claim SET hoogste_counter = ?, baseline_counter = ?, gereserveerd_ms = ?, verloopt_ms = ? WHERE uid_ref = ?`,
          [c, c, nu, nu + RESERVERING_MS, ref]);
        await conn.commit(); // T-2 COMMIT
        categorie('tap.herstart');
        return doorsturen(res, '/inschrijven');
      }

      if (i1.ok && rij.comm !== null) {
        // T-4: tik 2 bindt. Volgorde: claimrij (al gelockt) -> credentials.
        await conn.execute('UPDATE nfc_tag_claim SET hoogste_counter = ? WHERE uid_ref = ?', [c, ref]);
        let u;
        try {
          [u] = await conn.execute(
            'UPDATE credentials SET nfc_uid = ?, nfc_last_counter = ? WHERE commitment = ? AND nfc_uid IS NULL',
            [sun.uid, c, rij.comm]);
        } catch (e) {
          await conn.rollback(); categorie('tap.fout.binden ' + String(e && e.code)); return weiger(res);
        }
        if (u.affectedRows !== 1) { await conn.rollback(); categorie('tap.fout.binden'); return weiger(res); }
        await conn.execute(
          `UPDATE nfc_tag_claim SET status = 'gebonden', stroom = NULL, binding_hash = NULL, baseline_counter = NULL,
                  comm = NULL, gereserveerd_ms = NULL, verloopt_ms = NULL WHERE uid_ref = ?`, [ref]);
        await conn.commit(); // T-4 COMMIT
        regWis(ref, rij.binding_hash);
        categorie('insch.gebonden');
        return doorsturen(res, '/inschrijven/klaar', wisCookie());
      }
      // I-1 geldt niet: de houder begint opnieuw (v3 §5, D1). Afwijking of ontbrekende registratie wordt gelogd.
      if (i1.cat) na = { cat: i1.cat, extra: { aanleiding: 'houder-opnieuw', pad: 'tap' } };
    }

    // T-1: vrije tag (ook na verlopen, annuleren, of een 'gebonden'-rij zonder credential). Altijd een nieuw geheim.
    // (r1) bovengrens: geen nieuwe reservering; de tik is verbruikt, bestaande reserveringen blijven ongewijzigd.
    regOpruimen();
    if (aantalRegistraties >= REG_BOVENGRENS) {
      await conn.execute('UPDATE nfc_tag_claim SET hoogste_counter = ? WHERE uid_ref = ?', [c, ref]);
      await conn.commit();
      categorie('tap.geweigerd.tijd');
      weiger(res);
      na = { cat: 'REG_GRENS', extra: { aanleiding: 'weigering', pad: 'tap' } };
      return;
    }
    const nieuw = crypto.randomBytes(32).toString('base64url');
    const nieuwBh = bindingHash(nieuw);
    await conn.execute(
      `UPDATE nfc_tag_claim SET hoogste_counter = ?, status = 'gereserveerd', stroom = 'inschrijving', binding_hash = ?,
              baseline_counter = ?, comm = NULL, gereserveerd_ms = ?, verloopt_ms = ? WHERE uid_ref = ?`,
      [c, nieuwBh, c, nu, nu + RESERVERING_MS, ref]);
    // Registratie vóór de COMMIT (v5 §8 stap 6). Lukt dat niet (bovengrens intussen bereikt): terugdraaien.
    if (!regZet(ref, nieuwBh, nu, mono)) {
      await conn.rollback();
      categorie('tap.geweigerd.tijd');
      weiger(res);
      na = { cat: 'REG_GRENS', extra: { aanleiding: 'weigering', pad: 'tap' } };
      return;
    }
    await conn.commit(); // T-1 COMMIT
    categorie('tap.reservering');
    return doorsturen(res, '/inschrijven', zetCookie(nieuw));
  } catch (e) {
    // Een registratie die al geschreven is, blijft staan (onduidelijke COMMIT, v3 §7.3).
    if (conn) { try { await conn.rollback(); } catch { kapot = true; /* verbinding kapot: geen inhoud loggen */ } }
    categorie('tap.fout.db ' + String(e && e.code));
    return weiger(res);
  } finally {
    // Een verbinding waarop zelfs de ROLLBACK faalde, gaat nooit terug naar de pool.
    if (conn) { if (kapot) { try { conn.destroy(); } catch { /* al weg */ } } else conn.release(); }
    if (na) naAntwoord(na.cat, na.extra);
  }
}

// ── Login-tik (A-pad) ───────────────────────────────────────────────────────
// De beslissing en alle schrijfacties gebeuren in index.mjs (deps.bevestigLoginTik): één transactie in de volgorde
// sessions -> nfc_tag_claim -> credentials -> nonces -> padregistratie, met de bestaande checks van
// accepteerNfcSunTap (SUN, beide counters strikt hoger, precies één wachtende login-nonce, eigendom, slot,
// ZKP-poort) en daarna bevestigNonceLogin (slot, poort, SUN-bewijs). Hier alleen: claimrij garanderen,
// route-lock controleren, antwoorden. Weigeren = de vaste 403-pagina; geslaagd = de vaste 200-pagina.
const LOGIN_REDENEN = new Set(['SUN_UID_ONBEKEND', 'SUN_COUNTER_VEROUDERD', 'SUN_GEEN_WACHTENDE_SESSIE', 'NFC_EIGENDOM_MISMATCH',
  'COMM_VERGRENDELD', 'ZKP_POORT_ONBESLIST', 'ZKP_POORT_GEWEIGERD', 'NONCE_AL_VERBRUIKT', 'CLAIMRIJ_ONTBREEKT', 'SESSIE_ONBEKEND',
  'SUN_BEWIJS_ONTBREEKT', 'DATABASE_NIET_BEREIKBAAR', 'CMAC_OF_DECRYPT_ONGELDIG', 'CMAC_ONGELDIG', 'PICC_TAG_ONGELDIG',
  'TIK_ANDERE_LOGIN']);
async function verwerkLoginTik(req, res, deps, sun, args) {
  const ref = uidRef(sun.uid);
  const pool = await deps.getDb();
  if (!pool || typeof deps.bevestigLoginTik !== 'function') { categorie('tap.fout.db'); return weiger(res); }
  try {
    await pool.execute('INSERT INTO nfc_tag_claim (uid_ref) VALUES (?) ON DUPLICATE KEY UPDATE uid_ref = uid_ref', [ref]);
    if (!(await lockBevestigd(pool))) {
      if (route.aan) lockVerloren('controle');
      categorie('tap.geweigerd.tijd');
      weiger(res);
      naAntwoord(route.uitCategorie, { aanleiding: 'weigering', pad: 'login' });
      return;
    }
    // One line with the cookie outcome per login tap, never a value. It stays null (no line) when the tap was
    // refused before the cookie could be compared with a session.
    const loginCookie = leesLoginCookie(req);
    let u;
    try {
      u = await deps.bevestigLoginTik(args, ref, loginCookie);
    } finally {
      if (loginCookie.uitkomst !== null) categorie('tap.login.cookie ' + loginCookie.uitkomst);
    }
    if (u && u.ok === true) {
      categorie('tap.login.ok');
      // Clear the cookie, so it cannot stand in the way of a next login. Not on a refusal: then a second tap
      // from the same browser would count as a tap without a cookie.
      return pagina(res, PAGINA_TIK_OK, 'text/html; charset=utf-8', CSP_TIK_OK, wisLoginCookie());
    }
    const reden = u && LOGIN_REDENEN.has(u.reden) ? u.reden : 'overig';
    categorie('tap.login.geweigerd ' + reden);
    return weiger(res);
  } catch (e) {
    categorie('tap.fout.db ' + String(e && e.code));
    return weiger(res);
  }
}

// ── /api/inschrijving/* ─────────────────────────────────────────────────────
const challenges = new Map(); // binding_hash (hex) -> { challenge, verlooptMono, tagId, wPrfSalt } (monotone vervaltijd, v5 §8)

async function actieveReservering(pool, h) {
  const [r] = await pool.execute(
    `SELECT comm, verloopt_ms, ${NU_MS} AS nu_ms FROM nfc_tag_claim
      WHERE binding_hash = ? AND status = 'gereserveerd' AND verloopt_ms > ${NU_MS} LIMIT 1`, [h]);
  return r.length === 1 ? r[0] : null;
}

async function status(req, res, deps) {
  if (req.method !== 'GET') return apiFout(res);
  const geheim = leesCookie(req);
  const geen = { fase: 'geen', resterend_s: 0 };
  if (!geheim) return json(res, 200, geen);
  const pool = await deps.getDb();
  if (!pool) return json(res, 200, geen);
  try {
    const r = await actieveReservering(pool, bindingHash(geheim));
    if (!r) return json(res, 200, geen);
    const rest = Math.max(0, Math.ceil((Number(r.verloopt_ms) - Number(r.nu_ms)) / 1000));
    return json(res, 200, { fase: r.comm === null ? 'passkey' : 'tik2', resterend_s: rest });
  } catch (e) {
    categorie('insch.fout.db ' + String(e && e.code));
    return json(res, 200, geen);
  }
}

async function annuleer(req, res, deps) {
  const klaar = () => { res.writeHead(204, { ...VAST }); res.end(); };
  if (req.method !== 'POST' || req.headers.origin !== TAP_ORIGIN) return klaar();
  const geheim = leesCookie(req);
  if (!geheim) return klaar();
  const pool = await deps.getDb();
  if (!pool) return klaar();
  try {
    const bh = bindingHash(geheim);
    const [u] = await pool.execute(
      `UPDATE nfc_tag_claim SET status = 'vrij', stroom = NULL, binding_hash = NULL, baseline_counter = NULL, comm = NULL,
              gereserveerd_ms = NULL, verloopt_ms = NULL
        WHERE binding_hash = ? AND status = 'gereserveerd'`, [bh]);
    if (u.affectedRows > 0) { regWisBinding(bh); categorie('insch.annuleer'); }
  } catch (e) {
    categorie('insch.fout.db ' + String(e && e.code));
  }
  return klaar();
}

async function passkeyBegin(req, res, deps) {
  if (req.method !== 'POST' || req.headers.origin !== TAP_ORIGIN) return apiFout(res);
  const geheim = leesCookie(req);
  if (!geheim) return apiFout(res);
  const pool = await deps.getDb();
  if (!pool) return apiFout(res);
  const h = bindingHash(geheim);
  try {
    const r = await actieveReservering(pool, h);
    if (!r || r.comm !== null) return apiFout(res);
    const gebruiker = crypto.randomUUID();
    const options = await generateRegistrationOptions({
      rpName: 'PrismPass Demo',
      rpID: deps.rpId(),
      userID: new Uint8Array(Buffer.from(gebruiker)),
      userName: gebruiker.slice(0, 8),
      userDisplayName: 'PrismPass Gebruiker',
      attestationType: 'none',
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
      extensions: { prf: {} },
    });
    // D4: N1 (= credentials.tag_id, 256 bits) en de W-PRF-salt server-side, gebonden aan deze cookie (challenge-ingang).
    // De client gebruikt ze om W via PRF en C = Poseidon(W, N1) te berekenen; complete leest ze terug uit deze ingang.
    const tagId = crypto.randomBytes(32).toString('hex');
    const wPrfSalt = crypto.randomBytes(32).toString('hex');
    challenges.set(h.toString('hex'), { challenge: options.challenge, verlooptMono: monoNu() + msNs(CHALLENGE_MS), tagId, wPrfSalt });
    return json(res, 200, { options, tagId, wPrfSalt });
  } catch (e) {
    categorie('insch.fout ' + String(e && e.code));
    return apiFout(res);
  }
}

async function passkeyComplete(req, res, deps) {
  if (req.method !== 'POST' || req.headers.origin !== TAP_ORIGIN) return apiFout(res);
  const geheim = leesCookie(req);
  if (!geheim) return apiFout(res);
  const h = bindingHash(geheim);
  const sleutel = h.toString('hex');
  const ch = challenges.get(sleutel);
  challenges.delete(sleutel);                              // eenmalig, ook bij een fout
  // Route uit (geen lock, cluster-worker, andere modus): weigeren vóór elk ander werk, niets schrijven.
  if (!route.aan) {
    apiFout(res);
    naAntwoord(route.uitCategorie, { aanleiding: 'weigering', pad: 'passkey' });
    return;
  }
  if (!ch || monoNu() >= ch.verlooptMono) return apiFout(res);
  const response = req.body && req.body.response;
  if (!response || typeof response !== 'object') return apiFout(res);

  let info;
  try {
    const v = await verifyRegistrationResponse({
      response,
      expectedChallenge: ch.challenge,
      expectedOrigin: TAP_ORIGIN,                          // B1: alleen de tap-origin, alleen voor dit endpoint
      expectedRPID: deps.rpId(),
    });
    if (!v.verified) { categorie('insch.passkey.ongeldig'); return apiFout(res); }
    info = v.registrationInfo;
  } catch {
    categorie('insch.passkey.ongeldig');
    return apiFout(res);
  }
  const credID = info.credential?.id ?? info.credentialID;
  const credPubKey = info.credential?.publicKey ?? info.credentialPublicKey;
  const credCounter = info.credential?.counter ?? info.counter ?? 0;
  const credIDBuffer = credID instanceof Uint8Array ? Buffer.from(credID) : Buffer.from(credID, 'base64url');
  const comm = commUitCredentialId(credIDBuffer);
  // D4: N1 en de salt uit de eigen challenge-ingang (nooit van de client); C van de client, alleen vorm en bereik
  // getoetst (de server kan C niet aan W relateren; de ZKP bij de eerste login doet dat).
  const tagId = typeof ch.tagId === 'string' ? ch.tagId : null;
  const wPrfSalt = typeof ch.wPrfSalt === 'string' ? ch.wPrfSalt : null;
  const cWaarde = req.body && req.body.c;

  const pool = await deps.getDb();
  if (!pool) return apiFout(res);
  let conn = null;
  let kapot = false;
  let na = null;
  try {
    conn = await pool.getConnection();
    await conn.beginTransaction();
    // Lock-volgorde: eerst de claimrij (precies één, eigen cookie, fase A0), dan pas credentials.
    // De verloopgrenzen (DB en monotoon) worden pas ná de lock getoetst, niet in de WHERE van het FOR UPDATE-statement.
    const [rij] = await conn.execute(
      `SELECT uid_ref, binding_hash, gereserveerd_ms, verloopt_ms FROM nfc_tag_claim
        WHERE binding_hash = ? AND status = 'gereserveerd' AND comm IS NULL FOR UPDATE`, [h]);
    const mono = monoNu();
    if (!(await lockBevestigd(conn))) {
      await conn.rollback();
      if (route.aan) lockVerloren('controle');
      apiFout(res);
      na = { cat: route.uitCategorie, extra: { aanleiding: 'weigering', pad: 'passkey' } };
      return;
    }
    if (rij.length !== 1) { await conn.rollback(); categorie('insch.geen-reservering'); return apiFout(res); }
    const nu = await nuNaLock(conn);
    if (!Number.isFinite(nu)) {
      await conn.rollback(); categorie('insch.geweigerd.tijd'); apiFout(res);
      na = { cat: 'TIJD_DB_ONLEESBAAR', extra: { aanleiding: 'weigering', pad: 'passkey' } };
      return;
    }
    const i1 = toetsI1(rij[0].uid_ref, rij[0], nu, mono);
    if (!i1.ok) {
      await conn.rollback(); categorie('insch.geen-reservering'); apiFout(res);
      if (i1.cat) na = { cat: i1.cat, extra: { aanleiding: 'weigering', pad: 'passkey' } };
      return;
    }
    // D4 (fail-closed): zonder geldige C, N1 of salt geen rij en geen halve credential. Ná de tijdtoetsen (I-1), zodat
    // hun categorieën (K10) ongewijzigd gelogd blijven.
    if (!geldigeC(cWaarde) || !tagId || !wPrfSalt) {
      await conn.rollback(); categorie('insch.c.ongeldig'); return apiFout(res);
    }
    try {
      // B14: GEEN ON DUPLICATE KEY UPDATE. vrijgegeven = 0. D4: tag_id (N1) en poseidon_c (C) in dezelfde INSERT.
      await conn.execute(
        `INSERT INTO credentials (commitment, credential_id, public_key, counter, wprf_salt, tag_id, poseidon_c, vrijgegeven)
         VALUES (?, ?, ?, ?, ?, ?, ?, 0)`,
        [comm, credIDBuffer.toString('base64url'), Buffer.from(credPubKey).toString('base64url'), credCounter, wPrfSalt, tagId, cWaarde]);
    } catch (e) {
      await conn.rollback();
      categorie('insch.account.geweigerd ' + String(e && e.code));
      return apiFout(res);
    }
    await conn.execute('UPDATE nfc_tag_claim SET comm = ? WHERE uid_ref = ?', [comm, rij[0].uid_ref]);
    await conn.commit(); // PK COMMIT
    categorie('insch.account');
    return json(res, 200, { fase: 'tik2' });
  } catch (e) {
    if (conn) { try { await conn.rollback(); } catch { kapot = true; /* geen inhoud */ } }
    categorie('insch.fout.db ' + String(e && e.code));
    return apiFout(res);
  } finally {
    if (conn) { if (kapot) { try { conn.destroy(); } catch { /* al weg */ } } else conn.release(); }
    if (na) naAntwoord(na.cat, na.extra);
  }
}

// ── Sweep T-7 (niet dragend; alleen dataminimalisatie) ───────────────────────
// Eén claimrij per statement: eerst niet-vergrendelend kandidaten lezen, dan per rij een
// voorwaardelijke UPDATE die de verloopvoorwaarde zelf opnieuw toetst. Een rij wordt alleen vrijgegeven als
// ook I-2 geldt (beide klokken verlopen) en dit proces de route-lock heeft; zonder actieve route: niets.
export async function veegVerlopenReserveringen(getDb) {
  try {
    regOpruimen();
    if (!route.aan) return 0;
    const pool = await getDb();
    if (!pool) return 0;
    if (!(await lockBevestigd(pool))) { lockVerloren('controle'); return 0; }
    const [kand] = await pool.execute(
      `SELECT uid_ref, binding_hash, gereserveerd_ms, verloopt_ms, ${NU_MS} AS nu_ms FROM nfc_tag_claim
        WHERE status = 'gereserveerd' AND verloopt_ms < ${NU_MS} - ${SWEEP_MARGE_MS} LIMIT ${SWEEP_LIMIT}`);
    let n = 0;
    for (const k of kand) {
      if (!Buffer.isBuffer(k.binding_hash)) continue;
      if (!toetsI2(k.uid_ref, k, Number(k.nu_ms), monoNu()).ok) continue;
      const [u] = await pool.execute(
        `UPDATE nfc_tag_claim SET status = 'vrij', stroom = NULL, binding_hash = NULL, baseline_counter = NULL, comm = NULL,
                gereserveerd_ms = NULL, verloopt_ms = NULL
          WHERE uid_ref = ? AND binding_hash = ? AND status = 'gereserveerd' AND verloopt_ms < ${NU_MS} - ${SWEEP_MARGE_MS}`,
        [k.uid_ref, k.binding_hash]);
      if (u.affectedRows > 0) regWis(k.uid_ref, k.binding_hash);
      n += u.affectedRows;
    }
    if (n > 0) categorie('insch.verlopen ' + n);
    return n;
  } catch (e) {
    try { categorie('insch.sweep.fout ' + String(e && e.code)); } catch { /* nooit gooien */ }
    return 0;
  }
}

// ── Installatie: als allereerste middleware, vóór CORS, static, berichten en PrismWall (F10) ──
export function installeerTapRoute(app, deps) {
  const jsonBody = express.json({ limit: '64kb' });
  app.use((req, res, next) => {
    const host = String(req.headers.host || '').toLowerCase();
    const p = pad(req);
    const tapHost = host === TAP_HOST;
    if (!tapHost) {
      // Nieuwe paden via een andere Host: geweigerd, en nooit door naar PrismWall (querystring).
      if (isRoutePad(p)) return nietGevonden(res);
      return next();
    }
    // Tap-host: alleen de nieuwe routes; al het andere is niet bereikbaar (ST17/ST18).
    if (p === '/tap') return verwerkTap(req, res, deps);
    if (p === '/inschrijven' && req.method === 'GET') return pagina(res, PAGINA_INSCHRIJVEN, 'text/html; charset=utf-8');
    if (p === '/inschrijven/klaar' && req.method === 'GET') return pagina(res, PAGINA_KLAAR, 'text/html; charset=utf-8');
    if (p === '/inschrijven.js' && req.method === 'GET') return pagina(res, SCRIPT_INSCHRIJVEN, 'text/javascript; charset=utf-8');
    if (p === '/webauthn-crypto.js' && req.method === 'GET') return pagina(res, SCRIPT_WEBAUTHN_CRYPTO, 'text/javascript; charset=utf-8');
    if (API_PADEN.has(p)) {
      if (p === '/api/inschrijving/status') return status(req, res, deps);
      if (p === '/api/inschrijving/annuleer') return annuleer(req, res, deps);
      return jsonBody(req, res, (err) => {
        if (err) return apiFout(res);
        if (p === '/api/inschrijving/passkey-begin') return passkeyBegin(req, res, deps);
        return passkeyComplete(req, res, deps);
      });
    }
    return nietGevonden(res);
  });
  // Route-lock en keepalive (§4, X2, X3); tot de lock er is, staat de route uit en weigert elke beslissing.
  startTijdcontrole(deps);
  const timer = setInterval(() => { veegVerlopenReserveringen(deps.getDb); }, SWEEP_INTERVAL_MS);
  return { timer };
}
