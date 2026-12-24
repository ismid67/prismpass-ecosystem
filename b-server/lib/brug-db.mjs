// B-brug, databasedeel. Patroon van challenge-stub-v2.mjs (bron-a): uitsluitend voorbereide
// statements (execute), tijdslimiet per stap, fouten alleen als vaste code (nooit SQL-parameters, mysql2-fouten
// worden niet doorgegeven), reset bij teruggave van elke verbinding.
// Twee pools: de LEESPOOL voert alleen de procedures uit (die beginnen met COMMIT en mogen nooit op een verbinding
// met open B-werk draaien); de SCHRIJFPOOL raakt alleen prismid.bridge_tokens en leest prismid.services.
// v3 (C+): de schrijfpool roept ook brug_uitgifte en brug_opruimen aan (DEFINER-procedures die zelf schrijven; ze
// beginnen met COMMIT, en de schrijfpool heeft nooit open werk: elke instructie is autocommit). B zelf heeft op
// bridge_tokens alleen SELECT (8 kolommen) en UPDATE (challenge_hash, gebruikt_op, geslaagd_op).
// B neemt nooit een lock op A: A wordt alleen via de READ ONLY/READ COMMITTED-procedures gelezen.
// v3.1 (P6 (1)): de tijdslimiet ruimt nu op. `lees` en `schrijf` zijn een dun omhulsel om de mysql2-pool: execute
// haalt de verbinding zelf op en meldt haar bij de lopende stap (AsyncLocalStorage). Verloopt de tijdslimiet, dan gaat
// die verbinding niet terug naar de pool maar wordt ze vernietigd (de pool maakt bij een volgend verzoek een nieuwe),
// en de instructie die nog op de server loopt, wordt gestopt met KILL op de eigen thread (een aparte, kortlevende
// verbinding van dezelfde gebruiker; MySQL staat dat alleen toe voor threads van die gebruiker zelf). Lukt de KILL niet,
// dan sluit de server de thread zodra de lopende instructie eindigt. Alle aanroepen, ook de compare-and-swap, zijn
// tekstueel ongewijzigd.
import mysql from 'mysql2/promise';
import { AsyncLocalStorage } from 'node:async_hooks';

export class BrugDbFout extends Error {
  constructor(code) { super(code); this.name = 'BrugDbFout'; this.code = code; this.stack = `BrugDbFout: ${code}`; }
}

const lopend = new AsyncLocalStorage();   // per stap: { conn, verlopen, stop }

async function stap(fn, ms) {
  let timer;
  const ctx = { conn: null, verlopen: false, stop: null };
  const werk = lopend.run(ctx, fn);
  werk.catch(() => {});   // een te laat afgebroken aanroep geeft geen onafgehandelde fout
  try {
    return await Promise.race([werk, new Promise((_, weg) => {
      timer = setTimeout(() => {
        ctx.verlopen = true;
        const c = ctx.conn;
        ctx.conn = null;
        if (c) {
          const t = c.connection?.threadId ?? c.threadId;
          try { c.destroy(); } catch { /* al dicht */ }
          if (typeof ctx.stop === 'function') ctx.stop(t).catch(() => {});
        }
        weg(new Error('TIJD'));
      }, ms);
    })]);
  } catch {
    throw new BrugDbFout('DATABASEFOUT');
  } finally {
    clearTimeout(timer);
  }
}

// Zie stub :146-157: mysql2 3.22.2 leest pool.config.resetOnRelease bij elke teruggave; ontbreekt het veld, weiger.
// v3.1 (P4 (9)): geëxporteerd voor de test die faalt als deze interne eigenschap van mysql2 ontbreekt.
export function zetReset(pool) {
  const config = pool?.pool?.config;
  if (!config || typeof config.resetOnRelease !== 'boolean') throw new BrugDbFout('RESET_NIET_BESCHIKBAAR');
  config.resetOnRelease = true;
}

// v3.1 (P6 (1)): omhulsel om een mysql2-pool met alleen execute en end.
function maakPool(opties, stop) {
  const ruw = mysql.createPool(opties);
  zetReset(ruw);
  return {
    ruw,
    async execute(sql, params) {
      const ctx = lopend.getStore() ?? null;
      const c = await ruw.getConnection();
      if (ctx?.verlopen) { c.release(); throw new Error('TIJD'); }   // te laat uit de wachtrij: niets uitvoeren
      if (ctx) { ctx.conn = c; ctx.stop = stop; }
      try {
        return await c.execute(sql, params);
      } finally {
        if (!ctx?.verlopen) { if (ctx) ctx.conn = null; c.release(); }   // na een time-out: al vernietigd
      }
    },
    end: () => ruw.end(),
  };
}

const procRijen = ([r]) => (Array.isArray(r) && Array.isArray(r[0]) ? r[0] : null);

export function maakBrugDb({ host, port, user, password, leesLimiet = 1, schrijfLimiet = 1, queueLimiet = 8,
  connectTimeoutMs = 2000, stapTijdslimietMs = 3000 }) {
  const basis = { host, port: Number(port), user, password, waitForConnections: true, queueLimit: queueLimiet,
    connectTimeout: connectTimeoutMs, supportBigNumbers: true, bigNumberStrings: true };
  // v3.1 (P6 (1)): de lopende instructie van een vernietigde verbinding op de server stoppen (alleen een eigen thread).
  const stop = async (threadId) => {
    if (!Number.isSafeInteger(threadId) || threadId <= 0) return;
    let c = null;
    try {
      c = await mysql.createConnection({ host, port: Number(port), user, password, connectTimeout: connectTimeoutMs });
      await c.query(`KILL ${threadId}`);   // geheel getal uit mysql2 zelf, geen invoer van buiten
    } catch { /* best effort */ } finally { if (c) { try { c.destroy(); } catch { /* */ } } }
  };
  const lees = maakPool({ ...basis, connectionLimit: leesLimiet }, stop);
  const schrijf = maakPool({ ...basis, connectionLimit: schrijfLimiet }, stop);
  const ms = stapTijdslimietMs;

  return {
    // ── lezen van A (alleen procedures, leespool) ──
    leesSessieId: (sessieId) => stap(() => lees.execute('CALL prismid.v3c_lees_sessie(?)', [sessieId]).then(procRijen), ms),
    // v2 (H3): alleen bij een open token (begin) of de net verbruikte rij (complete); de tijd komt van de applicatieklok.
    // v3 (C+): de procedure krijgt het RUWE token en hasht het zelf (SHA2(p_token, 256) = sha256hex(token)).
    leesBegin: (comm, token, nu) => stap(() => lees.execute('CALL prismid.brug_lees_begin(?, ?, ?)', [comm, token, nu]).then(procRijen), ms),
    leesComplete: (comm, token, nu) => stap(() => lees.execute('CALL prismid.brug_lees_complete(?, ?, ?)', [comm, token, nu]).then(procRijen), ms),

    // ── prismid (schrijfpool) ──
    async serviceActief(serviceId) {
      const [r] = await stap(() => schrijf.execute(
        'SELECT 1 FROM prismid.services WHERE service_id = ? AND ingetrokken IS NULL', [serviceId]), ms);
      return r.length === 1;
    },
    // v3 (C+): opruimen via de procedure brug_opruimen (B heeft geen DELETE meer). De procedure begrenst nu en marge
    // met de databaseklok: grens = LEAST(nu, dbklok + 30 s) - GREATEST(marge, 60 s). Geeft het aantal verwijderde rijen.
    // v3.1 (P4 (7)): alleen de periodieke opruimer in server.mjs roept dit nog aan, niet meer elke uitgifte.
    async ruimOp(nu, margeMs) {
      const rijen = await stap(() => schrijf.execute('CALL prismid.brug_opruimen(?, ?)', [nu, margeMs]).then(procRijen), ms);
      return Array.isArray(rijen) && rijen.length === 1 ? Number(rijen[0].verwijderd) : 0;
    },
    // v3 (C+): uitgifte via de procedure brug_uitgifte (B heeft geen INSERT meer). De procedure toetst de sessie zelf,
    // leidt comm en de sessie-hash af en vervangt het token van die comm (delete plus insert, één transactie).
    // Uitkomst: alleen een vaste code ('OK' of een weigeringscode), nooit een waarde.
    async uitgifte({ sessieId, tokenHash, serviceId, nu, ttlMs, maxLeeftijdMs }) {
      const rijen = await stap(() => schrijf.execute('CALL prismid.brug_uitgifte(?, ?, ?, ?, ?, ?)',
        [sessieId, tokenHash, serviceId, nu, ttlMs, maxLeeftijdMs]).then(procRijen), ms);
      const code = Array.isArray(rijen) && rijen.length === 1 ? rijen[0].code : null;
      return typeof code === 'string' && /^[A-Z_]{1,32}$/.test(code) ? code : 'ONVERWACHT';
    },
    async zoekOpenToken(tokenHash, nu) {
      const [r] = await stap(() => schrijf.execute(
        `SELECT comm, sessie_hash, service_id FROM prismid.bridge_tokens
          WHERE token_hash = ? AND gebruikt_op IS NULL AND verloopt > ?`, [tokenHash, nu]), ms);
      return r.length === 1 ? r[0] : null;
    },
    // B-begin: bindt (of vervangt) de challenge aan een open token. Verbruikt het token niet.
    async zetChallenge(tokenHash, challengeHash, nu) {
      const [r] = await stap(() => schrijf.execute(
        `UPDATE prismid.bridge_tokens SET challenge_hash = ?
          WHERE token_hash = ? AND gebruikt_op IS NULL AND verloopt > ?`, [challengeHash, tokenHash, nu]), ms);
      return r.affectedRows === 1;
    },
    // B-complete stap 1: compare-and-swap. Precies één rij = dit verzoek heeft token én challenge verbruikt.
    async verbruik(tokenHash, challengeHash, nu) {
      const [r] = await stap(() => schrijf.execute(
        `UPDATE prismid.bridge_tokens SET gebruikt_op = ?
          WHERE token_hash = ? AND challenge_hash = ? AND gebruikt_op IS NULL AND verloopt > ?`,
        [nu, tokenHash, challengeHash, nu]), ms);
      return r.affectedRows;
    },
    // v2 (H6): het succes van precies dit verbruik vastleggen; true alleen bij precies één rij.
    async zetGeslaagd(tokenHash, nu) {
      const [r] = await stap(() => schrijf.execute(
        `UPDATE prismid.bridge_tokens SET geslaagd_op = ?
          WHERE token_hash = ? AND gebruikt_op = ? AND geslaagd_op IS NULL`, [nu, tokenHash, nu]), ms);
      return r.affectedRows === 1;
    },
    async leesVerbruikt(tokenHash, nu) {
      const [r] = await stap(() => schrijf.execute(
        'SELECT comm, sessie_hash, service_id FROM prismid.bridge_tokens WHERE token_hash = ? AND gebruikt_op = ?',
        [tokenHash, nu]), ms);
      return r.length === 1 ? r[0] : null;
    },
    async sluit() { await Promise.allSettled([lees.end(), schrijf.end()]); },
  };
}
