// B-brug: eigen Node-proces (ESM, Node 22), alleen op 127.0.0.1. Drie routes, alleen POST met JSON:
//   /b/brug-uitgifte  {sessieId}                          -> 200 {token}
//   /b/brug-begin     {token}                             -> 200 {options, wPrfSalt, tagId}
//   /b/brug-complete  {token, assertie, bewijs, publicSignals} -> 200 {ok:true}
// Elke weigering, om welke reden ook, is dezelfde reeks bytes: 403 {"ok":false}. De oorzaak gaat alleen als vaste
// code naar de log (logCode); nooit token, challenge, sessie-id, comm, publieke signalen of bewijs.
// Een querystring wordt geweigerd: het token en het sessie-id mogen nooit in een URL.
// Serverronde 18+: twee productieroutes erbij (lib/brug18.mjs), met hetzelfde brugtoken:
//   /b/18plus-begin    {token, index}                          -> 200 {options, ..., root_van_merkle, pad, richting}
//   /b/18plus-complete {token, assertie, bewijs, publicSignals} -> 200 {uitkomst} (alleen uitkomst, nooit reden; R03)
// Vorm- en tokenfouten blijven 403 {"ok":false}. De demo-uitgever (lib/demo-uitgever.mjs, prefix /b/demo-uitgever/)
// is een losse laag: alleen geladen bij CONFIG.DEMO_UITGEVER = 'aan'; anders bestaan die routes niet (403).
import http from 'node:http';
import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { CONFIG, controleerConfig } from './config.mjs';
import { maakBrug } from './lib/brug.mjs';
import { maakBrugDb } from './lib/brug-db.mjs';
import { leesCnf } from './lib/cnf.mjs';
import { maakBrug18, VKEY_SHA256 } from './lib/brug18.mjs';
import { maakRootLezer, maakBestandsBron, SOORT_DEMO } from './lib/root-lezer.mjs';

export const WEIGERING = Buffer.from('{"ok":false}', 'utf8');
const KOPPEN = Object.freeze({
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'no-store',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
});
const ROUTES = new Map([['/b/brug-uitgifte', 'uitgifte'], ['/b/brug-begin', 'begin'], ['/b/brug-complete', 'complete'],
  ['/b/18plus-begin', '18plus-begin'], ['/b/18plus-complete', '18plus-complete']]);
const CODE = /^[A-Z0-9_]{1,64}$/;

// Alleen een vaste code; iets anders wordt ONVERWACHT, zodat er nooit invoer in de log kan komen (stub :54-57).
// 18+: routes = de routekaart van dit proces (productie, plus de demo-routes als die aan staan).
export function maakLogger(schrijf = (s) => console.log(s), routes = ROUTES) {
  return (route, code) => schrijf(`[prismid-brug] ${routes.has(route) ? routes.get(route) : 'route'} ${CODE.test(code) ? code : 'ONVERWACHT'}`);
}

function stuur(res, status, buf, extra = {}) {
  res.writeHead(status, { ...KOPPEN, ...extra, 'Content-Length': buf.length });
  res.end(buf);
}

// v2 (H5): te groot = { teGroot: true }; er wordt dan niets meer gebufferd (de rest van de body wordt weggegooid) en
// de handler stuurt de uniforme weigering met Connection: close. Een afgebroken of foute verbinding = null.
function leesBody(req, max) {
  return new Promise((ok) => {
    const lengte = Number(req.headers['content-length']);
    if (Number.isFinite(lengte) && lengte > max) { req.resume(); ok({ teGroot: true }); return; }
    const delen = [];
    let n = 0, klaar = false;
    const stop = (v) => { if (!klaar) { klaar = true; ok(v); } };
    req.on('data', (d) => {
      if (klaar) return;                                   // na de grens: niet meer bufferen
      n += d.length;
      if (n > max) { delen.length = 0; stop({ teGroot: true }); } else delen.push(d);
    });
    req.on('end', () => stop({ buf: Buffer.concat(delen) }));
    req.on('error', () => stop(null));
    req.on('aborted', () => stop(null));
  });
}

// brug: { uitgifte, begin, complete, '18plus-begin', '18plus-complete', [demo-*] }; log(route, code); routes: pad -> naam
// 18+: een geslaagd antwoord met logCode (bijvoorbeeld uitkomst geweigerd, reden ROOT_ONGELIJK) logt die vaste code.
export function maakHandler({ brug, config = CONFIG, log = maakLogger(), routes = ROUTES }) {
  return async function handler(req, res) {
    const pad = typeof req.url === 'string' ? req.url : '';
    const route = routes.get(pad);
    try {
      if (!route || req.method !== 'POST') { log(pad, 'ROUTE'); return stuur(res, 403, WEIGERING); }
      if (!/^application\/json(;|$)/i.test(req.headers['content-type'] || '')) { log(pad, 'CONTENT_TYPE'); return stuur(res, 403, WEIGERING); }
      const gelezen = await leesBody(req, config.BODY_MAX_BYTES);
      if (gelezen?.teGroot) {
        log(pad, 'BODY_TE_GROOT');
        res.once('finish', () => setImmediate(() => req.destroy()));   // daarna de verbinding sluiten
        return stuur(res, 403, WEIGERING, { Connection: 'close' });
      }
      if (!gelezen?.buf) { log(pad, 'BODY'); return stuur(res, 403, WEIGERING); }
      const ruw = gelezen.buf;
      let body;
      try { body = JSON.parse(ruw.toString('utf8')); } catch { log(pad, 'JSON'); return stuur(res, 403, WEIGERING); }
      if (!body || typeof body !== 'object' || Array.isArray(body)) { log(pad, 'JSON'); return stuur(res, 403, WEIGERING); }
      const uitkomst = await brug[route](body);
      if (uitkomst?.ok === true) {
        if (uitkomst.logCode) log(pad, uitkomst.logCode);
        return stuur(res, 200, Buffer.from(JSON.stringify(uitkomst.data), 'utf8'));
      }
      log(pad, uitkomst?.code || 'ONVERWACHT');
      return stuur(res, 403, WEIGERING);
    } catch (e) {
      log(pad, e?.name === 'BrugDbFout' ? e.code : 'ONVERWACHT');
      if (!res.headersSent) { try { stuur(res, 403, WEIGERING); } catch { /* verbinding weg */ } }
    }
  };
}

// Pakket 2: het wachtwoord komt uit het argument (alleen de bestaande tests) of, zonder argument,
// uit B's eigen cnf (config.DB.cnfPad; lib/cnf.mjs). Niet meer uit process.env: staat PRISMID_B_WACHTWOORD toch in de
// omgeving, dan start B niet (dan staat het wachtwoord in een unit, pm2-dump of shell, en ook in /proc/<pid>/environ).
// Een fout noemt alleen een vaste code, nooit een waarde uit de cnf.
export const VERBODEN_OMGEVING = 'PRISMID_B_WACHTWOORD';
// 18+: maakDb en klok zijn alleen voor de lokale routetests (een nagebootste database, een vaste klok); zonder argument
// gelden de echte database en Date.now, zoals in pakket 2 en 3.
export async function start({ config = CONFIG, wachtwoord, log, maakDb = maakBrugDb, klok = Date.now } = {}) {
  const fouten = controleerConfig(config);
  if (fouten.length) throw new Error('CONFIG_ONGELDIG ' + fouten.join(','));
  if (Object.hasOwn(process.env, VERBODEN_OMGEVING)) throw new Error('GEEN_DB_WACHTWOORD WACHTWOORD_IN_OMGEVING');
  let ww = wachtwoord, poort = config.DB.port;
  if (typeof ww !== 'string') {
    let cnf;
    try { cnf = leesCnf(config.DB.cnfPad, { user: config.DB.user }); }
    catch (e) { throw new Error('GEEN_DB_WACHTWOORD ' + (e?.name === 'CnfFout' ? e.code : 'CNF_ONVERWACHT')); }
    ww = cnf.password;
    if (cnf.port !== undefined) poort = cnf.port;
  }
  if (typeof ww !== 'string' || ww.length === 0) throw new Error('GEEN_DB_WACHTWOORD');
  const db = maakDb({ ...config.DB, port: poort, password: ww, leesLimiet: config.DB.leesLimiet,
    schrijfLimiet: config.DB.schrijfLimiet, queueLimiet: config.DB.queueLimiet,
    connectTimeoutMs: config.DB.connectTimeoutMs, stapTijdslimietMs: config.DB.stapTijdslimietMs });
  ww = undefined;
  const brug = maakBrug({ db, config });
  // 18+ (C1, C3, C6, C7): de lijst uit het bestand in de StateDirectory; SIMULATED ISSUER alleen als de demo aan staat.
  // Een ontbrekende of ongeldige lijst laat B gewoon starten; de 18+-routes geven dan uitgever_niet_bereikbaar.
  const demoAan = config.DEMO_UITGEVER === 'aan';
  const lezer = maakRootLezer(maakBestandsBron(config.LIJST_PAD), { vkeySha256: VKEY_SHA256,
    soortenToegestaan: demoAan ? [SOORT_DEMO] : [], ondertekening: config.LIJST_ONDERTEKENING, klok });
  await lezer.ververs();
  const brug18 = maakBrug18({ db, config, lezer, klok });
  const afhandeling = { ...brug, '18plus-begin': brug18.begin, '18plus-complete': brug18.complete };
  const routes = new Map(ROUTES);
  if (demoAan) {
    // dynamische import: bij 'uit' wordt het bestand niet gelezen en mag het ontbreken; bij 'aan' en ontbrekend start B niet
    const { maakDemoUitgever, DEMO_ROUTES } = await import('./lib/demo-uitgever.mjs');
    Object.assign(afhandeling, maakDemoUitgever({ pad: config.LIJST_PAD, vkeySha256: VKEY_SHA256, lezer, klok }));
    for (const [p, n] of Object.entries(DEMO_ROUTES)) routes.set(p, n);
  }
  log = log ?? maakLogger(undefined, routes);
  const server = http.createServer(maakHandler({ brug: afhandeling, config, log, routes }));
  // v3.1 (P4 (8)): grenzen uit config.mjs (SERVER)
  server.headersTimeout = config.SERVER.headersTimeoutMs;
  server.requestTimeout = config.SERVER.requestTimeoutMs;
  server.keepAliveTimeout = config.SERVER.keepAliveTimeoutMs;
  server.maxRequestsPerSocket = config.SERVER.maxRequestsPerSocket;
  server.maxConnections = config.SERVER.maxConnections;
  // v3 (C+): periodiek opruimen via de procedure brug_opruimen (geen DELETE-recht meer voor B).
  const opruimer = setInterval(() => {
    db.ruimOp(Date.now(), config.OPRUIM_MARGE_MS).catch(() => log('', 'OPRUIMING_MISLUKT'));
  }, config.OPRUIM_INTERVAL_MS);
  opruimer.unref();
  await new Promise((ok, fout) => { server.once('error', fout); server.listen(config.POORT, config.HOST, ok); });
  const sluit = async () => { clearInterval(opruimer); await new Promise((ok) => server.close(() => ok())); await db.sluit(); };
  return { server, db, sluit, lezer };
}

// Direct gestart (node server.mjs): luistert op CONFIG.HOST:CONFIG.POORT; SIGINT/SIGTERM sluit netjes.
// v3.1 (P4 (5)): alleen als dit bestand zelf het hoofdscript is (zelfde echte pad als process.argv[1]); een import
// uit een test of uit een ander script dat op server.mjs eindigt, start niets. In v3 startte ook elk hoofdscript
// waarvan de naam op 'server.mjs' eindigde. Onder pm2: NEEDS TEST (argv[1] moet dit bestand zijn).
export function isHoofdscript(argv1 = process.argv[1], dit = fileURLToPath(import.meta.url)) {
  if (typeof argv1 !== 'string' || argv1.length === 0) return false;
  try {
    const a = realpathSync(argv1);
    const b = realpathSync(dit);
    return process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b;
  } catch { return false; }
}

// Pakket 3 (L04): procesbrede foutafhandeling, gelijk aan A. foutCategorie, stapelFrames en logProcesFout
// zijn gekopieerd uit a-server/index.mjs (:109-124, :1350-1385), niet geïmporteerd (modulair: B hangt
// niet af van code van A). Het commentaar hieronder is dat van A; B draait onder systemd (prismid-b.service), niet pm2.
// De twee process.on-handlers worden pas geregistreerd ná start() in het hoofdscriptblok hieronder.

// Category of a thrown value for log lines: the error code or the error class name, never the
// message text (it can contain query values, ids or nonces). Any value may be thrown, also null,
// a string or an object without a message. Never throws.
function foutCategorie(e) {
  try {
    if (e instanceof Error) {
      if (typeof e.code === 'string' && /^[A-Z0-9_]{1,40}$/.test(e.code)) return e.code;
      if (typeof e.name === 'string' && /^[A-Za-z]{1,40}$/.test(e.name)) return e.name;
      return 'Error';
    }
    return e === null ? 'null' : typeof e;
  } catch (leesFout) {
    return 'onbekend';
  }
}

// Stack frames of an Error for the process-wide log: only the 'at ...' lines that follow the header.
// The header (name and message, possibly over several lines and with values in it) is skipped by
// matching it exactly; when it cannot be matched, no frames are returned, so message text can never
// be taken for a frame. At most 20 frames of at most 200 characters. Never throws.
function stapelFrames(e) {
  try {
    if (!(e instanceof Error)) return [];
    const stapel = e.stack;
    if (typeof stapel !== 'string') return [];
    const naam = String(e.name);
    // V8 writes the header at construction; mysql2 sets the message afterwards, so its header is the name alone.
    let rest = null;
    for (const kop of [naam + ': ' + String(e.message), naam]) {
      if (stapel.startsWith(kop + '\n')) { rest = stapel.slice(kop.length + 1); break; }
    }
    if (rest === null) return [];
    const frames = [];
    for (const regel of rest.split('\n')) {
      const r = regel.trim();
      if (!r.startsWith('at ')) break;
      frames.push(r.slice(0, 200));
      if (frames.length === 20) break;
    }
    return frames;
  } catch (leesFout) {
    return [];
  }
}

// Process-wide last resort (R9): log the category and the stack frames, never the message (it can
// contain ids or query values), then stop with exit code 1 as Node does without a handler; pm2
// restarts the process. The process never continues after an unknown error, also when logging
// throws. Registered after start-up initialisation, so a failing start still prints Node's own error.
function logProcesFout(soort, e) {
  console.error('[proces] ' + soort + ': ' + foutCategorie(e) + stapelFrames(e).map((f) => '\n[proces]   ' + f).join(''));
}

if (isHoofdscript()) {
  const { sluit } = await start();
  console.log(`[prismid-brug] luistert op ${CONFIG.HOST}:${CONFIG.POORT}`);
  // Pakket 3: pas na een geslaagde start() (een mislukte start toont nog Node's eigen fout, zoals in A).
  process.on('unhandledRejection', (reden) => {
    try { logProcesFout('unhandledRejection', reden); } finally { process.exit(1); }
  });
  process.on('uncaughtException', (e) => {
    try { logProcesFout('uncaughtException', e); } finally { process.exit(1); }
  });
  const op = () => { sluit().finally(() => process.exit(0)); };
  process.once('SIGINT', op);
  process.once('SIGTERM', op);
}
