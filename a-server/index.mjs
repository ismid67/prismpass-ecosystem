/**
 * PrismPass A chain server (clean rebuild, 2 Nov 2026). NOT DEPLOYED.
 *
 * Serves the A chain and the prismpass.nl demo:
 *   login         : login-begin, login-complete, discoverable-begin, discoverable-verifieer
 *   proof and tap : nonce-genereer (login only), verifieer-login, nonce-status, the /tap route (tap-route.mjs)
 *   session       : sessie-check, logout
 * Also kept: verifieer-g (outside the A chain, touches PrismID, no effect on the session).
 * Accounts are created only by the enrolment on the tap host (tap-route.mjs); the registration routes
 * on the main host (register-begin, register-complete, registreer-poseidon-c) were removed (stap 9).
 *
 * API paths, status codes, response texts and console messages of the kept routes match
 * the reference version (index.mjs sha256 07d7d154...cf9f), with two exceptions:
 *   - nonce-genereer issues login nonces only; without sessieId it answers 400 SESSIE_ONTBREEKT,
 *     and its answer no longer contains code/codeExpires;
 *   - login-complete and discoverable-verifieer no longer return prfCapable.
 *
 * Error handling (R9, 3 Nov 2026): every async route runs through veiligeRoute(); log lines carry
 * an error category (foutCategorie), never error text; a connection whose rollback failed is destroyed, not returned to the pool
 * (geefVerbindingTerug); unhandledRejection/uncaughtException are logged by category and stack frames
 * (never the message) and stop the process.
 * verifieer-login answers 503 (fail-closed) when the outcome could not be written to the gate (kleine rondes, stap 1).
 * WebAuthn verification errors answer the route's fixed text 'Verificatie mislukt' (400/401 unchanged);
 * the library text goes to the log as a category only (kleine rondes, stap 3).
 * No X-Powered-By header; errors that reach Express (bad JSON, too large a body, bad percent-encoding)
 * get a fixed JSON answer without stack or paths; the client's vkeyHash is not logged (stap 4).
 */
import dotenv from 'dotenv';
// .env path: the ENV_FILE environment variable, or .env in the working directory; keep it outside the web root.
dotenv.config({ path: process.env.ENV_FILE || '.env' });

import { webcrypto } from 'crypto';
if (!globalThis.crypto) globalThis.crypto = webcrypto;
import crypto from 'crypto';
import mysql from 'mysql2/promise';
import express from 'express';
import { generateAuthenticationOptions, verifyAuthenticationResponse } from '@simplewebauthn/server';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import { mkdirSync, readFileSync } from 'fs';
import { appendFile, stat, rename } from 'fs/promises';
import { performance } from 'perf_hooks';
import { groth16 } from 'snarkjs';
import { decryptPiccData, generateSdmSessionKey, extractUidAndCounter, calculateCmac, truncateCmac } from 'ntag424-nodejs';
import { installeerTapRoute, zetLoginCookie } from './tap-route.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));

// ═══════════════════════════════════════════════════════════════════════════
// 1. Configuration
// ═══════════════════════════════════════════════════════════════════════════
const DB_HOST = process.env.DB_HOST;
const DB_USER = process.env.DB_USER;
const DB_PASS = process.env.DB_PASS;
const DB_NAME = process.env.DB_NAME;
const PORT = process.env.PORT || 3000;

const RP_ID = 'prismpass.nl';
// WebAuthn compares clientDataJSON.origin exactly against this list.
const LOGIN_ORIGINS = ['https://prismpass.nl'];

const SESSIE_TTL_MS = 24 * 60 * 60 * 1000;   // session lifetime, counted from sessions.aangemaakt
const NONCE_TTL_MS = 120000;                 // login nonce lifetime

// ═══════════════════════════════════════════════════════════════════════════
// 2. Database and housekeeping
// ═══════════════════════════════════════════════════════════════════════════
let db = null;
// Returns the shared pool, or null when the database cannot be reached. Never throws.
async function getDb() {
  if (db) return db;
  try {
    db = mysql.createPool({
      host: DB_HOST, user: DB_USER, password: DB_PASS, database: DB_NAME,
      waitForConnections: true,
      connectionLimit: 5,
      enableKeepAlive: true,
      keepAliveInitialDelay: 10000
    });
    const conn = await db.getConnection();
    // Self-migrating columns used by the A chain; no-op when they already exist.
    await conn.execute(`ALTER TABLE credentials ADD COLUMN IF NOT EXISTS poseidon_c VARCHAR(80) NULL`).catch(() => {});
    await conn.execute(`ALTER TABLE credentials ADD COLUMN wprf_salt VARCHAR(64) NULL`).catch(() => {});
    const [actieveDbCheck] = await conn.execute('SELECT DATABASE() AS actieve_db, CURRENT_USER() AS actieve_gebruiker');
    console.log('ACTIEVE DATABASE BIJ OPSTART:', JSON.stringify(actieveDbCheck[0]));
    conn.release();
    console.log('Database verbonden');
  } catch (e) {
    console.error('Database fout:', foutCategorie(e));
    db = null;
  }
  return db;
}

// Reads e.message only when e is an Error with a string message; any other thrown
// value yields null, so nothing of it reaches the log. Never throws.
function veiligeFoutmelding(e) {
  try {
    if (e instanceof Error) {
      const ruw = e.message;
      if (typeof ruw === 'string') return ruw.slice(0, 120);
    }
  } catch (leesFout) {
    return null;
  }
  return null;
}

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

// Returns a pool connection after a transaction. When its rollback failed, the connection may still
// hold an open transaction with row locks; returned to the pool, the next beginTransaction on it
// would commit that half-finished work implicitly. Such a connection is destroyed instead, so the
// server rolls the transaction back (same rule as tap-route.mjs). Never throws.
function geefVerbindingTerug(conn, rollbackMislukt) {
  try {
    if (rollbackMislukt) conn.destroy();
    else conn.release();
  } catch (e) { /* connection already gone */ }
}

// Expired-nonce sweep: deletes nonces whose expiry passed more than a minute ago.
// Constants are fixed on purpose and not configurable through the environment.
const NONCE_SWEEP_INTERVAL_MS = 60000;
const NONCE_SWEEP_MARGE_MS = 60000;
const NONCE_SWEEP_LIMIET = 500;
let nonceSweepBezig = false;
async function ruimVerlopenNoncesOp() {
  if (nonceSweepBezig) return { ok: false, reden: 'BEZIG' };
  nonceSweepBezig = true;
  try {
    const dbSweep = await getDb();
    if (!dbSweep) return { ok: false, reden: 'GEEN_DB' };
    // LIMIT is a module constant (integer), not input.
    const [r] = await dbSweep.execute(
      'DELETE FROM nonces WHERE expires < ? LIMIT ' + NONCE_SWEEP_LIMIET,
      [Date.now() - NONCE_SWEEP_MARGE_MS]
    );
    if (r.affectedRows > 0) console.log('[nonce-sweep] verwijderd:', r.affectedRows);
    return { ok: true, verwijderd: r.affectedRows };
  } catch (e) {
    const melding = veiligeFoutmelding(e);
    if (melding === null) console.error('[nonce-sweep] mislukt: onbekende fout');
    else console.error('[nonce-sweep] mislukt:', melding);
    return { ok: false, reden: 'FOUT' };
  } finally {
    nonceSweepBezig = false;
  }
}
const nonceSweepTimer = setInterval(ruimVerlopenNoncesOp, NONCE_SWEEP_INTERVAL_MS);
nonceSweepTimer.unref?.();

// Path registration: one row per tap attempt with an opaque nonce reference.
// nonce_ref = first 16 bytes of SHA-256(ASCII(tag) || 0x00 || ASCII(nonce)), as 32 upper-case hex.
// Test vector: 00112233445566778899AABBCCDDEEFF -> 24385BE9A1AF42FE3E4B1CF68B936958
const PADREG_TAG = 'PrismPass-padregistratie-nonceref-v1';
const PADREG_NONCE_VORM = /^[0-9A-F]{32}$/;
function padregNonceRef(nonceWaarde) {
  if (typeof nonceWaarde !== 'string' || !PADREG_NONCE_VORM.test(nonceWaarde)) return null;
  const h = crypto.createHash('sha256');
  h.update(Buffer.from(PADREG_TAG, 'ascii'));
  h.update(Buffer.from([0x00]));
  h.update(Buffer.from(nonceWaarde, 'ascii'));
  return h.digest('hex').slice(0, 32).toUpperCase();
}
// Allowed outcome codes. 'geweigerd_cas_login' belongs to the CAS path, which this
// version no longer has; the code stays in the list so existing rows stay valid.
const PADREG_CODES = ['afgerond', 'geweigerd_cas_login', 'geweigerd_sessie_onbekend', 'geweigerd_zkp_poort', 'geweigerd_slot', 'wacht_zkp_poort'];
// The attempt number is computed in the same statement, so there is no read-then-write window.
const PADREG_INSERT =
  'INSERT INTO padregistratie_login (nonce_ref, poging, pad, uitkomst, dag) ' +
  'SELECT ?, COALESCE(m.mx, 0) + 1, ?, ?, UTC_DATE() ' +
  'FROM (SELECT MAX(poging) AS mx FROM padregistratie_login WHERE nonce_ref = ?) AS m';
// `uitvoerder` is a pool or a connection inside a running transaction. Never throws.
async function padregSchrijf(uitvoerder, { nonceWaarde, pad, uitkomst }) {
  const ref = padregNonceRef(nonceWaarde);
  if (ref === null) return { ok: false, reden: 'NONCE_VORM' };
  if (!PADREG_CODES.includes(uitkomst)) return { ok: false, reden: 'CODE_ONBEKEND' };
  if (pad !== 'SUN' && pad !== 'CAS') return { ok: false, reden: 'PAD_ONBEKEND' };
  try {
    if (!uitvoerder) return { ok: false, reden: 'GEEN_DB' };
    const [r] = await uitvoerder.execute(PADREG_INSERT, [ref, pad, uitkomst, ref]);
    if (r.affectedRows !== 1) return { ok: false, reden: 'GEEN_RIJ' };
    return { ok: true };
  } catch (e) {
    console.error('[padreg] INSERT mislukt');
    return { ok: false, reden: 'INSERT_FOUT' };
  }
}

// Path registration retention: 30 days, compared with the database clock (UTC_DATE()).
const PADREG_SWEEP_INTERVAL_MS = 3600000;
const PADREG_SWEEP_LIMIET = 500;
const PADREG_BEWAARDAGEN = 30;
let padregSweepBezig = false;
async function ruimOudePadregistratiesOp() {
  if (padregSweepBezig) return { ok: false, reden: 'BEZIG' };
  padregSweepBezig = true;
  try {
    const dbSweep = await getDb();
    if (!dbSweep) return { ok: false, reden: 'GEEN_DB' };
    const [r] = await dbSweep.execute(
      'DELETE FROM padregistratie_login WHERE dag < UTC_DATE() - INTERVAL ' +
      PADREG_BEWAARDAGEN + ' DAY LIMIT ' + PADREG_SWEEP_LIMIET
    );
    if (r.affectedRows > 0) console.log('[padreg-sweep] verwijderd:', r.affectedRows);
    return { ok: true, verwijderd: r.affectedRows };
  } catch (e) {
    const melding = veiligeFoutmelding(e);
    if (melding === null) console.error('[padreg-sweep] mislukt: onbekende fout');
    else console.error('[padreg-sweep] mislukt:', melding);
    return { ok: false, reden: 'FOUT' };
  } finally {
    padregSweepBezig = false;
  }
}
const padregSweepTimer = setInterval(ruimOudePadregistratiesOp, PADREG_SWEEP_INTERVAL_MS);
padregSweepTimer.unref?.();

// ═══════════════════════════════════════════════════════════════════════════
// 3. Account helpers (in-memory caches backed by the credentials table)
// ═══════════════════════════════════════════════════════════════════════════
const users = new Map();                // comm -> { comm, tagId? }
const webauthnChallenges = new Map();   // comm | discoverableToken -> { challenge, type }
const webauthnCredentials = new Map();  // comm -> { credentialID, publicKey, counter }

// Returns the cached tag id for comm, creating a random 256-bit value when none is cached.
function ensureTagId(comm) {
  let u = users.get(comm);
  if (!u) {
    u = { comm, aangemaakt: new Date().toISOString() };
    users.set(comm, u);
  }
  if (!u.tagId) u.tagId = crypto.randomBytes(32).toString('hex');
  return u.tagId;
}

// Write-once: an existing tag_id is never overwritten.
async function persisteerTagId(comm, tagId) {
  try {
    const dbConn = await getDb();
    if (!dbConn) return;
    await dbConn.execute('UPDATE credentials SET tag_id = COALESCE(tag_id, ?) WHERE commitment = ?', [tagId, comm]);
  } catch (e) { /* the caller continues without persistence */ }
}

async function haalWPrfSalt(comm) {
  try {
    const dbConn = await getDb();
    if (!dbConn) return null;
    const [rows] = await dbConn.execute('SELECT wprf_salt FROM credentials WHERE commitment = ?', [comm]);
    return rows.length ? rows[0].wprf_salt : null;
  } catch (e) {
    return null;
  }
}

async function haalPoseidonC(comm) {
  try {
    const dbConn = await getDb();
    if (!dbConn) return null;
    const [rows] = await dbConn.execute('SELECT poseidon_c FROM credentials WHERE commitment = ?', [comm]);
    return rows.length ? rows[0].poseidon_c : null;
  } catch (e) {
    return null;
  }
}

// Loads a credential into the cache from the database (cache miss after a restart).
async function laadCredential(comm) {
  let cred = webauthnCredentials.get(comm);
  if (cred) return cred;
  try {
    const dbConn = await getDb();
    if (!dbConn) return null;
    const [rows] = await dbConn.execute(
      'SELECT credential_id, public_key, counter, tag_id FROM credentials WHERE commitment = ?',
      [comm]
    );
    if (!rows.length) return null;
    cred = { credentialID: rows[0].credential_id, publicKey: rows[0].public_key, counter: rows[0].counter };
    webauthnCredentials.set(comm, cred);
    if (rows[0].tag_id) users.set(comm, { comm, tagId: rows[0].tag_id });
    return cred;
  } catch (e) {
    return null;
  }
}

// ═══════════════════════════════════════════════════════════════════════════
// 4. NTAG424 SUN verification and tap acceptance
// ═══════════════════════════════════════════════════════════════════════════
// The key is loaded per request. Missing, empty, all-zero or malformed: every SUN is
// refused before anything is decrypted. One master key for all tags (no diversification).
const SUN_SLEUTEL_VORM = /^[0-9a-fA-F]{32}$/;
let sunSleutelGemeld = false;
function sunSleutel() {
  const ruw = process.env.NFC_SUN_MASTER_KEY_HEX;
  let fout = null;
  if (typeof ruw !== 'string' || ruw === '') fout = 'ontbrekend';
  else if (!SUN_SLEUTEL_VORM.test(ruw)) fout = 'formaat';
  else if (/^0+$/.test(ruw)) fout = 'nul';
  if (fout) {
    if (!sunSleutelGemeld) {
      sunSleutelGemeld = true;
      console.error('[sun-sleutel] NFC_SUN_MASTER_KEY_HEX ' + fout + '; SUN-verificatie weigert elk verzoek (fail-closed, O85)');
    }
    return null;
  }
  return Buffer.from(ruw, 'hex');
}
const PICC_DATA_TAG_VALID = 0xC7;

// Returns { geldig: true, uid, counter } only after the CMAC over the session MAC key matches.
function verifyNfcSun({ piccDataHex, cmacHex, encHex }) {
  const sleutel = sunSleutel();
  if (!sleutel) return { geldig: false, reden: 'CMAC_OF_DECRYPT_ONGELDIG' };
  let piccPlain;
  try {
    piccPlain = decryptPiccData(Buffer.from(piccDataHex, 'hex'), sleutel);
  } catch (err) {
    return { geldig: false, reden: 'CMAC_OF_DECRYPT_ONGELDIG' };
  }
  if (!piccPlain) return { geldig: false, reden: 'CMAC_OF_DECRYPT_ONGELDIG' };
  // The library does not check the PICCDataTag byte itself.
  if (piccPlain[0] !== PICC_DATA_TAG_VALID) return { geldig: false, reden: 'PICC_TAG_ONGELDIG' };
  // uid and counter are not trusted or returned before the CMAC check below succeeds.
  const { uid, counterInt } = extractUidAndCounter(piccPlain);
  const sessionMacKey = generateSdmSessionKey(
    sleutel,
    Buffer.from([0x3C, 0xC3]),
    uid, counterInt,
    { uidMirroring: true, readCounter: true }
  );
  // With SDMENCFileData mirroring the CMAC input is ASCII-hex(enc) || "&cmac="; without it, empty.
  const macInput = encHex
    ? Buffer.concat([
        Buffer.from(Buffer.from(encHex, 'hex').toString('hex').toUpperCase(), 'ascii'),
        Buffer.from('&cmac=', 'ascii'),
      ])
    : Buffer.alloc(0);
  const calculatedCmac = truncateCmac(calculateCmac(sessionMacKey, macInput)).toString('hex').toUpperCase();
  if (calculatedCmac !== cmacHex.toUpperCase()) return { geldig: false, reden: 'CMAC_ONGELDIG' };
  return { geldig: true, uid: uid.toString('hex').toUpperCase(), counter: counterInt };
}

// One-time SUN proof: created only after a verified CMAC and after the commit that consumed
// this nonce, bound to that nonce, removed on use. Not exported; no route can create one.
const sunBewijzen = new WeakMap();
function maakSunBewijs(nonceWaarde) {
  const bewijs = Object.freeze({ soort: 'sun-bewijs' });
  sunBewijzen.set(bewijs, nonceWaarde);
  return bewijs;
}
function verbruikSunBewijs(bewijs, nonceWaarde) {
  if (!bewijs || typeof bewijs !== 'object') return false;
  if (!nonceWaarde) return false;
  if (sunBewijzen.get(bewijs) !== nonceWaarde) return false;
  sunBewijzen.delete(bewijs);
  return true;
}

// Account lock: a session of comm can only become 'geldig' when credentials.vrijgegeven = 1.
async function commIsVrijgegeven(conn, comm) {
  if (!comm) return false;
  const [rijen] = await conn.execute('SELECT vrijgegeven FROM credentials WHERE commitment = ? FOR SHARE', [comm]);
  if (rijen.length !== 1) return false;
  return rijen[0].vrijgegeven === 1;
}

// Login cookie: ties a tap to the browser that did the passkey step. The value is a hash over a fixed purpose
// text and the session id, so nothing extra is stored and the session id itself is not in the cookie.
const LOGIN_COOKIE_DOEL = Buffer.from('PrismPass-login-cookie-v1', 'ascii');
function loginCookieWaarde(sessieId) {
  return crypto.createHash('sha256')
    .update(Buffer.concat([LOGIN_COOKIE_DOEL, Buffer.from([0x00]), Buffer.from(String(sessieId), 'utf8')]))
    .digest('hex');
}
function hoortBijSessie(cookieWaarde, sessieId) {
  const a = Buffer.from(String(cookieWaarde), 'utf8');
  const b = Buffer.from(loginCookieWaarde(sessieId), 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// Accepts a tap for a pending login. Lock order: sessions -> nfc_tag_claim -> credentials -> nonces
// -> path registration. A valid SUN with a higher counter always advances the stored counter,
// also when the login is refused afterwards.
// opties.loginCookie ({ uitkomst, waarde }, from the tap route): uitkomst is null when there is a well-formed
// cookie value to compare; it is set here to 'gelijk' or 'anders'.
async function accepteerNfcSunTap(pool, { piccDataHex, cmacHex, encHex }, opties = {}) {
  const claimRef = opties && Buffer.isBuffer(opties.claimRef) ? opties.claimRef : null;
  const loginCookie = (opties && opties.loginCookie) || null;
  const sunResultaat = verifyNfcSun({ piccDataHex, cmacHex, encHex });
  if (!sunResultaat.geldig) return { geldig: false, reden: sunResultaat.reden };

  // Step 1: uid -> comm without a lock; step 3 re-checks it under the lock.
  const [uidRijen] = await pool.execute('SELECT commitment FROM credentials WHERE nfc_uid = ?', [sunResultaat.uid]);
  if (uidRijen.length !== 1) return { geldig: false, reden: 'SUN_UID_ONBEKEND' };
  const commitment = uidRijen[0].commitment;

  const conn = await pool.getConnection();
  let rollbackMislukt = false;
  try {
    await conn.beginTransaction();

    // Step 2: lock the session row of comm; its gate value is the one decided on in step 7.
    const [sessieRijen] = await conn.execute(
      'SELECT sessie_id, verificatie_poort FROM sessions WHERE comm = ? FOR UPDATE',
      [commitment]
    );
    const sessieRij = sessieRijen.length === 1 ? sessieRijen[0] : null;

    let claimHwm = null;
    if (claimRef) {
      const [claimRijen] = await conn.execute('SELECT hoogste_counter FROM nfc_tag_claim WHERE uid_ref = ? FOR UPDATE', [claimRef]);
      if (claimRijen.length !== 1) {
        await conn.rollback();
        return { geldig: false, reden: 'CLAIMRIJ_ONTBREEKT' };
      }
      claimHwm = claimRijen[0].hoogste_counter === null ? null : Number(claimRijen[0].hoogste_counter);
    }

    // Step 3: lock the credential row on its primary key and re-check the uid.
    const [credRijen] = await conn.execute(
      'SELECT nfc_uid, nfc_last_counter FROM credentials WHERE commitment = ? FOR UPDATE',
      [commitment]
    );
    if (credRijen.length !== 1 || credRijen[0].nfc_uid !== sunResultaat.uid) {
      await conn.rollback();
      return { geldig: false, reden: 'SUN_UID_ONBEKEND' };
    }
    const { nfc_last_counter } = credRijen[0];

    // Step 4: the counter must be higher than the stored counter and the claim high-water mark.
    if ((nfc_last_counter !== null && sunResultaat.counter <= nfc_last_counter) ||
        (claimHwm !== null && sunResultaat.counter <= claimHwm)) {
      await conn.rollback();
      return { geldig: false, reden: 'SUN_COUNTER_VEROUDERD' };
    }

    // Refuse, but commit the new counter (and optionally a path registration row).
    const weigerMetCounter = async (reden, padregUitkomst = null, padregNonce = null) => {
      await conn.execute('UPDATE credentials SET nfc_last_counter = ? WHERE commitment = ?', [sunResultaat.counter, commitment]);
      if (claimRef) {
        await conn.execute('UPDATE nfc_tag_claim SET hoogste_counter = ? WHERE uid_ref = ?', [sunResultaat.counter, claimRef]);
      }
      if (padregUitkomst && padregNonce) {
        await padregSchrijf(conn, { nonceWaarde: padregNonce, pad: 'SUN', uitkomst: padregUitkomst });
      }
      await conn.commit();
      return { geldig: false, reden };
    };

    // Step 5: exactly one open, unexpired login nonce of this account; anything else is refused.
    const [kandidaten] = await conn.execute(
      `SELECT n.*, s.comm AS sessie_comm
       FROM nonces n
       JOIN sessions s ON s.sessie_id = n.sessie_id
       WHERE s.comm = ?
         AND n.doel = 'login'
         AND n.bevestigd = 0
         AND n.expires > ?
       ORDER BY n.aangemaakt ASC
       LIMIT 2
       FOR UPDATE OF n`,
      [commitment, Date.now()]
    );
    if (kandidaten.length !== 1) return await weigerMetCounter('SUN_GEEN_WACHTENDE_SESSIE');
    const { sessie_comm, ...nonceRij } = kandidaten[0];
    if (!sessieRij || nonceRij.sessie_id !== sessieRij.sessie_id) return await weigerMetCounter('SUN_GEEN_WACHTENDE_SESSIE');
    if (sessie_comm !== commitment) {
      await conn.rollback();
      return { geldig: false, reden: 'NFC_EIGENDOM_MISMATCH' };
    }
    const nonceWaarde = nonceRij.nonce_waarde;

    // Compare the login cookie with the session read under the lock in step 2. An earlier check would not do:
    // another login can replace the session until that lock is held.
    if (loginCookie && loginCookie.uitkomst === null) {
      loginCookie.uitkomst = hoortBijSessie(loginCookie.waarde, sessieRij.sessie_id) ? 'gelijk' : 'anders';
    }

    // Step 6: account lock, before the nonce is consumed.
    if (!(await commIsVrijgegeven(conn, commitment))) {
      return await weigerMetCounter('COMM_VERGRENDELD', 'geweigerd_slot', nonceWaarde);
    }

    // Step 7: gate decision on the value read under the lock in step 2. No final outcome yet:
    // keep the nonce, so a later tap within the nonce lifetime can still complete the login.
    // The gate is one value per session; 'geldig' only counts for this tap when this nonce itself was
    // consumed by a valid proof (zkp_geconsumeerd = 1, read in step 5 under FOR UPDATE OF n). Otherwise the
    // value may stem from an earlier nonce of the same session, and the tap waits as for an undecided gate.
    const poort = sessieRij.verificatie_poort;
    const eigenNonceBewezen = Number(nonceRij.zkp_geconsumeerd) === 1;
    if (poort !== 'geldig' && poort !== 'ongeldig' && poort !== 'malformed') {
      return await weigerMetCounter('ZKP_POORT_ONBESLIST', 'wacht_zkp_poort', nonceWaarde);
    }
    if (poort === 'geldig' && !eigenNonceBewezen) {
      return await weigerMetCounter('ZKP_POORT_ONBESLIST', 'wacht_zkp_poort', nonceWaarde);
    }

    // The tap comes from the browser of a different login: refuse, and keep the nonce. This sits after all other
    // checks and only where the tap would be accepted, so it can add a refusal but never change an existing one.
    // No cookie, or one that is not well-formed, is not a reason to refuse.
    if (poort === 'geldig' && loginCookie && loginCookie.uitkomst === 'anders') {
      return await weigerMetCounter('TIK_ANDERE_LOGIN');
    }

    // Final outcome: the nonce is consumed (compare-and-swap).
    const [nonceRes] = await conn.execute('UPDATE nonces SET bevestigd = 1 WHERE nonce_waarde = ? AND bevestigd = 0', [nonceWaarde]);
    if (nonceRes.affectedRows !== 1) return await weigerMetCounter('NONCE_AL_VERBRUIKT');

    await conn.execute('UPDATE credentials SET nfc_last_counter = ? WHERE commitment = ?', [sunResultaat.counter, commitment]);
    if (claimRef) {
      await conn.execute('UPDATE nfc_tag_claim SET hoogste_counter = ? WHERE uid_ref = ?', [sunResultaat.counter, claimRef]);
    }

    if (poort !== 'geldig') {
      await padregSchrijf(conn, { nonceWaarde, pad: 'SUN', uitkomst: 'geweigerd_zkp_poort' });
      await conn.commit();
      return { geldig: false, reden: 'ZKP_POORT_GEWEIGERD' };
    }

    await conn.commit();
    return { geldig: true, nonceWaarde, nonceRij, sunBewijs: maakSunBewijs(nonceWaarde) };
  } catch (err) {
    try {
      await conn.rollback();
    } catch (rollbackFout) {
      rollbackMislukt = true;
    }
    throw err;
  } finally {
    geefVerbindingTerug(conn, rollbackMislukt);
  }
}

// ═══════════════════════════════════════════════════════════════════════════
// 5. Sessions and the gate
// ═══════════════════════════════════════════════════════════════════════════
// Creates a new 'pending' session for comm. An existing session of comm is deleted in the
// same transaction, also when it is 'geldig' (one session per account).
async function claimSessieVoorComm(comm) {
  const dbPool = await getDb();
  if (!dbPool) return { fout: 'DATABASE_NIET_BEREIKBAAR' };
  let conn;
  try {
    conn = await dbPool.getConnection();
  } catch (fout) {
    return { fout: 'DATABASE_NIET_BEREIKBAAR' };
  }
  const nieuweSessieId = crypto.randomBytes(16).toString('hex').toUpperCase();
  const aangemaakt = Date.now();
  let rollbackMislukt = false;
  try {
    await conn.beginTransaction();
    const [rijen] = await conn.execute('SELECT sessie_id, status, aangemaakt FROM sessions WHERE comm=? FOR UPDATE', [comm]);
    const bestaandeSessie = rijen.length ? rijen[0] : null;
    const isVerlopen = bestaandeSessie && (aangemaakt - bestaandeSessie.aangemaakt > SESSIE_TTL_MS);
    const vervangtGeldig = !!(bestaandeSessie && bestaandeSessie.status === 'geldig' && !isVerlopen);
    if (bestaandeSessie) {
      await conn.execute('DELETE FROM sessions WHERE sessie_id=?', [bestaandeSessie.sessie_id]);
    }
    await conn.execute(
      'INSERT INTO sessions (sessie_id, status, comm, aangemaakt) VALUES (?, ?, ?, ?)',
      [nieuweSessieId, 'pending', comm, aangemaakt]
    );
    await conn.commit();
    if (vervangtGeldig) console.log('[sessie] sessie.vervangen');
    return { ok: true, sessieId: nieuweSessieId };
  } catch (fout) {
    try {
      await conn.rollback();
    } catch (rollbackFout) {
      rollbackMislukt = true;
      console.error('claimSessieVoorComm rollback-fout (genegeerd):', foutCategorie(rollbackFout));
    }
    if (fout instanceof Error && fout.code === 'ER_DUP_ENTRY') return { fout: 'CONCURRENCY_RACE' };
    console.error('claimSessieVoorComm transactiefout:', foutCategorie(fout));
    return { fout: 'DATABASE_NIET_BEREIKBAAR' };
  } finally {
    geefVerbindingTerug(conn, rollbackMislukt);
  }
}

async function claimSessieVoorCommMetRetry(comm, maxPogingen = 3) {
  let laatsteResultaat = null;
  for (let poging = 1; poging <= maxPogingen; poging++) {
    const resultaat = await claimSessieVoorComm(comm);
    if (resultaat.fout !== 'CONCURRENCY_RACE') return resultaat;
    laatsteResultaat = resultaat;
  }
  return laatsteResultaat;
}

// Reads the given columns (fixed names from this file, never request input) of one session.
async function haalSessieVeld(sessieId, velden = ['status', 'comm']) {
  const dbPool = await getDb();
  if (!dbPool) return { fout: 'DATABASE_NIET_BEREIKBAAR' };
  let conn;
  try {
    conn = await dbPool.getConnection();
  } catch (fout) {
    return { fout: 'DATABASE_NIET_BEREIKBAAR' };
  }
  try {
    const kolommen = velden.map(v => `\`${v}\``).join(', ');
    const [rijen] = await conn.execute(`SELECT ${kolommen} FROM sessions WHERE sessie_id=?`, [sessieId]);
    if (!rijen.length) return { fout: 'SESSIE_ONBEKEND' };
    return { ok: true, sessie: rijen[0] };
  } catch (fout) {
    console.error('haalSessieVeld DB-fout:', foutCategorie(fout));
    return { fout: 'DATABASE_NIET_BEREIKBAAR' };
  } finally {
    conn.release();
  }
}

// Deleting a session that does not exist counts as success.
async function verwijderSessie(sessieId) {
  const dbPool = await getDb();
  if (!dbPool) return { fout: 'DATABASE_NIET_BEREIKBAAR' };
  let conn;
  try {
    conn = await dbPool.getConnection();
  } catch (fout) {
    return { fout: 'DATABASE_NIET_BEREIKBAAR' };
  }
  try {
    await conn.execute('DELETE FROM sessions WHERE sessie_id=?', [sessieId]);
    return { ok: true };
  } catch (fout) {
    console.error('verwijderSessie DB-fout:', foutCategorie(fout));
    return { fout: 'DATABASE_NIET_BEREIKBAAR' };
  } finally {
    conn.release();
  }
}

// Writes the proof outcome to sessions.verificatie_poort, only while the session is 'pending'
// (the UPDATE itself is the check). Never throws.
async function zetVerificatiePoort(sessieId, uitkomst) {
  if (!sessieId) return { toegepast: false, reden: 'GEEN_SESSIE' };
  try {
    const dbPoort = await getDb();
    const [r] = await dbPoort.execute(
      "UPDATE sessions SET verificatie_poort=? WHERE sessie_id=? AND status='pending'",
      [uitkomst, sessieId]
    );
    if (r.affectedRows === 0) return { toegepast: false, reden: 'SESSIE_NIET_PENDING' };
    return { toegepast: true, reden: null };
  } catch (fout) {
    console.error('zetVerificatiePoort DB-fout, poort blijft ongezet:', foutCategorie(fout));
    return { toegepast: false, reden: 'DB_FOUT' };
  }
}

// The only place where a session becomes 'geldig'. Inside one transaction it requires:
// (1) the account is released, (2) verificatie_poort === 'geldig', (3) for a login nonce
// (purpose read from the database) a one-time SUN proof bound to that nonce, and (4) that this
// login nonce of this session still exists, is unexpired and was consumed by a valid proof (zkp_geconsumeerd = 1).
async function bevestigNonceLogin(sessieId, nieuweStatus, nieuweEcoToken, registratie = null, sunBewijs = null) {
  const dbPool = await getDb();
  if (!dbPool) return { fout: 'DATABASE_NIET_BEREIKBAAR' };
  let conn;
  try {
    conn = await dbPool.getConnection();
  } catch (fout) {
    return { fout: 'DATABASE_NIET_BEREIKBAAR' };
  }
  let rollbackMislukt = false;
  try {
    await conn.beginTransaction();
    const [rijen] = await conn.execute('SELECT verificatie_poort, comm FROM sessions WHERE sessie_id=? FOR UPDATE', [sessieId]);
    if (!rijen.length) {
      await conn.rollback();
      if (registratie) await padregSchrijf(conn, { nonceWaarde: registratie.nonceWaarde, pad: registratie.pad, uitkomst: 'geweigerd_sessie_onbekend' });
      return { fout: 'SESSIE_ONBEKEND' };
    }
    // (1) account lock
    if (!(await commIsVrijgegeven(conn, rijen[0].comm))) {
      await conn.rollback();
      if (registratie) await padregSchrijf(conn, { nonceWaarde: registratie.nonceWaarde, pad: registratie.pad, uitkomst: 'geweigerd_slot' });
      return { fout: 'COMM_VERGRENDELD' };
    }
    // (2) the gate: only an explicitly verified proof lets the login through
    const poort = rijen[0].verificatie_poort;
    if (poort !== 'geldig') {
      await conn.rollback();
      if (registratie) await padregSchrijf(conn, { nonceWaarde: registratie.nonceWaarde, pad: registratie.pad, uitkomst: 'geweigerd_zkp_poort' });
      return { fout: 'ZKP_POORT_GEWEIGERD' };
    }
    // (3) SUN proof; without a registration the purpose is unknown and the call is refused.
    // (4) proof on this nonce: the gate is per session, so a login nonce must itself have been consumed by a
    // valid proof (second layer of step 7 in accepteerNfcSunTap). The nonce row is read under this transaction
    // and must be exactly one row: purpose 'login', this session, not expired, zkp_geconsumeerd = 1. A missing
    // row (for example removed by the expired-nonce sweep after the tap committed) or any other value is
    // refused, never skipped. Lock order sessions -> credentials -> nonces.
    {
      let nonceKlopt = false;
      if (registratie && registratie.nonceWaarde) {
        const [nRijen] = await conn.execute(
          'SELECT doel FROM nonces WHERE nonce_waarde = ? AND sessie_id = ? AND expires > ? AND zkp_geconsumeerd = 1 FOR UPDATE',
          [registratie.nonceWaarde, sessieId, Date.now()]
        );
        nonceKlopt = nRijen.length === 1 && nRijen[0].doel === 'login';
      }
      if (!verbruikSunBewijs(sunBewijs, registratie ? registratie.nonceWaarde : null)) {
        await conn.rollback();
        return { fout: 'SUN_BEWIJS_ONTBREEKT' };
      }
      if (registratie && !nonceKlopt) {
        await conn.rollback();
        await padregSchrijf(conn, { nonceWaarde: registratie.nonceWaarde, pad: registratie.pad, uitkomst: 'geweigerd_zkp_poort' });
        return { fout: 'ZKP_POORT_GEWEIGERD' };
      }
    }
    const [resultaat] = await conn.execute('UPDATE sessions SET status=?, eco_token=? WHERE sessie_id=?', [nieuweStatus, nieuweEcoToken, sessieId]);
    // The 'afgerond' row is part of this transaction; if it fails, the login is not completed.
    if (registratie) {
      const reg = await padregSchrijf(conn, { nonceWaarde: registratie.nonceWaarde, pad: registratie.pad, uitkomst: 'afgerond' });
      if (!reg.ok) {
        await conn.rollback();
        console.error('[padreg] afronding teruggedraaid: registratie mislukt');
        return { fout: 'DATABASE_NIET_BEREIKBAAR' };
      }
    }
    await conn.commit();
    return { ok: true, aangepast: resultaat.affectedRows > 0 };
  } catch (fout) {
    try {
      await conn.rollback();
    } catch (rollbackFout) {
      rollbackMislukt = true;
      console.error('bevestigNonceLogin rollback-fout (genegeerd):', foutCategorie(rollbackFout));
    }
    console.error('bevestigNonceLogin transactiefout:', foutCategorie(fout));
    return { fout: 'DATABASE_NIET_BEREIKBAAR' };
  } finally {
    geefVerbindingTerug(conn, rollbackMislukt);
  }
}

// Tap callbacks used by tap-route.mjs.
async function wachtendeLoginVoorUid(uid) {
  const pool = await getDb();
  if (!pool || typeof uid !== 'string') return false;
  const [r] = await pool.execute(
    `SELECT 1 FROM credentials c JOIN sessions s ON s.comm = c.commitment JOIN nonces n ON n.sessie_id = s.sessie_id
      WHERE c.nfc_uid = ? AND n.doel = 'login' AND n.bevestigd = 0 AND n.expires > ? LIMIT 1`, [uid, Date.now()]);
  return r.length === 1;
}
async function bevestigLoginTik({ piccDataHex, cmacHex, encHex }, claimRef, loginCookie = null) {
  const pool = await getDb();
  if (!pool) return { ok: false, reden: 'DATABASE_NIET_BEREIKBAAR' };
  const sunResultaat = await accepteerNfcSunTap(pool, { piccDataHex, cmacHex, encHex }, { claimRef, loginCookie });
  if (!sunResultaat.geldig) return { ok: false, reden: sunResultaat.reden };
  const sessieId = sunResultaat.nonceRij && sunResultaat.nonceRij.sessie_id;
  const nieuweEcoToken = crypto.randomBytes(32).toString('hex');
  const b = await bevestigNonceLogin(sessieId, 'geldig', nieuweEcoToken,
    { nonceWaarde: sunResultaat.nonceWaarde, pad: 'SUN' }, sunResultaat.sunBewijs || null);
  if (b.fout) return { ok: false, reden: b.fout };
  return { ok: true };
}

// ═══════════════════════════════════════════════════════════════════════════
// 6. Proof helpers
// ═══════════════════════════════════════════════════════════════════════════
// Verification keys are read once at start-up; the hash of the raw bytes is compared with
// the hash the client sends (vkeyMatch).
const W_VERIFICATIE_VKEY_RAW = readFileSync(join(__dirname, 'public', 'zk', 'w_verificatie_verification_key.json'));
const W_VERIFICATIE_VKEY = JSON.parse(W_VERIFICATIE_VKEY_RAW.toString('utf8'));
const W_VERIFICATIE_VKEY_HASH = crypto.createHash('sha256').update(W_VERIFICATIE_VKEY_RAW).digest('hex');
console.log('[ZKP] w_verificatie verification-key hash (sha256):', W_VERIFICATIE_VKEY_HASH);

const W_VERIFICATIE_G_VKEY_RAW = readFileSync(join(__dirname, 'public', 'zk', 'w_verificatie_g_verification_key.json'));
const W_VERIFICATIE_G_VKEY = JSON.parse(W_VERIFICATIE_G_VKEY_RAW.toString('utf8'));
const W_VERIFICATIE_G_VKEY_HASH = crypto.createHash('sha256').update(W_VERIFICATIE_G_VKEY_RAW).digest('hex');
console.log('[ZKP] w_verificatie_g verification-key hash (sha256):', W_VERIFICATIE_G_VKEY_HASH);

// Identifies this process run in proof log lines.
const PROCESS_START_ID = new Date().toISOString().slice(0, 19) + '-' + crypto.randomBytes(2).toString('hex');
console.log('[ZKP] processStartId:', PROCESS_START_ID);

// Shape check before groth16.verify(), which returns false (not an error) for some
// malformed inputs; a shape error is reported as 'malformed', not 'ongeldig'.
function zkpInputVormcheck(proof, publicSignals, verwachtAantalPublic) {
  if (!Array.isArray(publicSignals) || publicSignals.length !== verwachtAantalPublic) {
    return 'publicSignals: verwacht ' + verwachtAantalPublic + ' elementen, kreeg ' +
      (Array.isArray(publicSignals) ? publicSignals.length : typeof publicSignals);
  }
  if (!publicSignals.every(s => typeof s === 'string' && /^[0-9]+$/.test(s))) {
    return 'publicSignals: bevat geen geldige decimale veldelementen';
  }
  if (!proof || typeof proof !== 'object') return 'proof: ontbreekt of geen object';
  if (!Array.isArray(proof.pi_a) || proof.pi_a.length !== 3) return 'proof.pi_a: onverwachte vorm';
  if (!Array.isArray(proof.pi_b) || proof.pi_b.length !== 3) return 'proof.pi_b: onverwachte vorm';
  if (!Array.isArray(proof.pi_c) || proof.pi_c.length !== 3) return 'proof.pi_c: onverwachte vorm';
  return null;
}

// Decimal field element -> 32-hex nonce key. A value >= 2^128 gives more than 32 characters
// and therefore never matches a nonce.
function decimaalNaarNonceHex(decimaal) {
  return BigInt(decimaal).toString(16).toUpperCase().padStart(32, '0');
}

// Running totals per process, printed with each proof log line.
const zkpVergelijkTelling = { geldig: 0, ongeldig: 0, malformed: 0 };

// ═══════════════════════════════════════════════════════════════════════════
// 7. HTTP server and the A chain routes
// ═══════════════════════════════════════════════════════════════════════════
try { mkdirSync(join(__dirname, 'tmp'), { recursive: true }); } catch (e) { /* only needed for the G log file */ }

const app = express();
// No framework banner on any answer.
app.disable('x-powered-by');
// The tap route is installed first (before JSON parsing and static files): on the tap host
// only its own paths are reachable, and on every other host its paths return 404.
installeerTapRoute(app, {
  getDb: () => getDb(),
  verifyNfcSun: (a) => verifyNfcSun(a),
  wachtendeLogin: (uid) => wachtendeLoginVoorUid(uid),
  bevestigLoginTik: (a, ref, loginCookie) => bevestigLoginTik(a, ref, loginCookie),
  rpId: () => RP_ID,
});
app.use(express.json());
app.use(express.static(join(__dirname, 'public')));

// Express 4 does not catch a rejected async handler, and Node stops the process on an unhandled
// rejection. Every async route therefore runs through this wrapper: an unexpected error gets the
// route's own fixed answer (status and body it already uses for a database failure, or 500 when it
// has none) and a log line with the error category only. Success paths are not touched.
const FOUT_INTERN = { error: 'Internal error' };
function veiligeRoute(naam, foutStatus, foutAntwoord, handler) {
  return async (req, res) => {
    try {
      await handler(req, res);
    } catch (e) {
      console.error('[route] ' + naam + ' onverwachte fout:', foutCategorie(e));
      if (!res.headersSent) {
        try { res.status(foutStatus).json(foutAntwoord); } catch (antwoordFout) { /* connection already gone */ }
      }
    }
  };
}

// ── Login ───────────────────────────────────────────────────────────────────
app.post('/api/webauthn/login-begin', veiligeRoute('login-begin', 500, FOUT_INTERN, async (req, res) => {
  const { commitment } = req.body;
  const cred = await laadCredential(commitment);
  if (!cred) return res.status(404).json({ error: 'No credential found' });
  const options = await generateAuthenticationOptions({
    rpID: RP_ID,
    userVerification: 'required',
    allowCredentials: [{ id: cred.credentialID, type: 'public-key' }],
    extensions: { prf: {} },
  });
  webauthnChallenges.set(commitment, { challenge: options.challenge, type: 'login' });
  res.json({ options });
}));

// Shared tail of login-complete and discoverable-verifieer: new pending session plus the
// values the browser needs for the proof (tag id, stored C, W-PRF salt).
async function rondPasskeyAf(res, comm) {
  const claimResultaat = await claimSessieVoorCommMetRetry(comm);
  if (claimResultaat.fout) return res.status(503).json({ error: 'Database temporarily unavailable' });
  const sessieId = claimResultaat.sessieId;
  const wearableDeadline = Date.now() + NONCE_TTL_MS;
  const tagId = ensureTagId(comm);
  await persisteerTagId(comm, tagId);
  const poseidonC = await haalPoseidonC(comm);
  const wPrfSalt = await haalWPrfSalt(comm);
  // Only on the successful answer: every earlier return or throw sends no login cookie.
  res.append('Set-Cookie', zetLoginCookie(loginCookieWaarde(sessieId)));
  return res.json({ sessieId, commitment: comm, status: 'pending', wearableDeadline, tagId, poseidonC, wPrfSalt });
}

app.post('/api/webauthn/login-complete', veiligeRoute('login-complete', 503, { error: 'Database temporarily unavailable' }, async (req, res) => {
  const { commitment, response } = req.body;
  const challengeData = webauthnChallenges.get(commitment);
  const cred = webauthnCredentials.get(commitment);
  if (!challengeData || !cred) return res.status(400).json({ error: 'No challenge or credential' });
  try {
    const verification = await verifyAuthenticationResponse({
      response,
      expectedChallenge: challengeData.challenge,
      expectedOrigin: LOGIN_ORIGINS,
      expectedRPID: RP_ID,
      credential: {
        id: cred.credentialID,
        publicKey: Buffer.from(cred.publicKey, 'base64url'),
        counter: cred.counter,
      },
    });
    if (!verification.verified) return res.status(401).json({ error: 'Verification failed' });
    cred.counter = verification.authenticationInfo?.newCounter ?? cred.counter;
    webauthnChallenges.delete(commitment);
    return await rondPasskeyAf(res, commitment);
  } catch (e) {
    // The library's error text stays on the server (category only); the client gets this route's fixed text.
    console.error('login-complete verificatiefout:', foutCategorie(e));
    res.status(401).json({ error: 'Verification failed' });
  }
}));

// Login without a known commitment: the system passkey picker chooses the credential.
app.post('/api/webauthn/discoverable-begin', veiligeRoute('discoverable-begin', 500, FOUT_INTERN, async (req, res) => {
  const options = await generateAuthenticationOptions({ rpID: RP_ID, userVerification: 'required' });
  const discoverableToken = crypto.randomBytes(16).toString('hex');
  webauthnChallenges.set(discoverableToken, { challenge: options.challenge, type: 'discoverable' });
  res.json({ discoverableToken, options });
}));

app.post('/api/webauthn/discoverable-verifieer', veiligeRoute('discoverable-verifieer', 503, { error: 'Database temporarily unavailable' }, async (req, res) => {
  const { discoverableToken, response } = req.body || {};
  const challengeData = webauthnChallenges.get(discoverableToken);
  if (!challengeData || challengeData.type !== 'discoverable' || !response?.id) {
    return res.status(400).json({ error: 'No challenge or invalid response' });
  }
  // Same derivation as the tap-host enrolment (commUitCredentialId): comm = sha256(credential id) first 16 hex.
  let comm;
  try {
    comm = crypto.createHash('sha256').update(Buffer.from(response.id, 'base64url')).digest('hex').slice(0, 16);
  } catch (e) {
    return res.status(400).json({ error: 'Invalid credential ID' });
  }
  const cred = await laadCredential(comm);
  if (!cred) {
    webauthnChallenges.delete(discoverableToken);
    return res.status(404).json({ error: 'Onbekend account' });
  }
  try {
    const verification = await verifyAuthenticationResponse({
      response,
      expectedChallenge: challengeData.challenge,
      expectedOrigin: LOGIN_ORIGINS,
      expectedRPID: RP_ID,
      credential: {
        id: cred.credentialID,
        publicKey: Buffer.from(cred.publicKey, 'base64url'),
        counter: cred.counter,
      },
    });
    if (!verification.verified) return res.status(401).json({ error: 'Verification failed' });
    cred.counter = verification.authenticationInfo?.newCounter ?? cred.counter;
    webauthnChallenges.delete(discoverableToken);
    return await rondPasskeyAf(res, comm);
  } catch (e) {
    // The library's error text stays on the server (category only); the client gets this route's fixed text.
    console.error('discoverable-verifieer verificatiefout:', foutCategorie(e));
    res.status(401).json({ error: 'Verification failed' });
  }
}));

// ── Login nonce ─────────────────────────────────────────────────────────────
// Issues the login nonce (N2) for a pending session: 128 random bits, valid 120 s.
// At most one open login nonce per session; the session row is locked while checking.
// Other query parameters (such as koppelToken, stapupToken or dienst_token) are ignored on purpose:
// with a sessieId the answer is always a login nonce for that session (decision R3, 3 Nov 2026).
app.get('/api/nonce-genereer', veiligeRoute('nonce-genereer', 503, { ok: false, reden: 'DATABASE_NIET_BEREIKBAAR' }, async (req, res) => {
  const sessieId = req.query.sessieId || null;
  if (!sessieId) return res.status(400).json({ ok: false, reden: 'SESSIE_ONTBREEKT' });

  const sessieVoorNonce = await haalSessieVeld(sessieId, ['status']);
  if (sessieVoorNonce.fout === 'DATABASE_NIET_BEREIKBAAR') {
    return res.status(503).json({ ok: false, reden: 'DATABASE_NIET_BEREIKBAAR' });
  }
  if (!sessieVoorNonce.ok || sessieVoorNonce.sessie.status !== 'pending') {
    return res.status(403).json({ ok: false, reden: 'SESSIE_NIET_PENDING' });
  }

  const nonce = crypto.randomBytes(16).toString('hex').toUpperCase();
  const expires = Date.now() + NONCE_TTL_MS;
  const aangemaakt = Date.now();
  let conn = null;
  let weigering = null;
  let rollbackMislukt = false;
  try {
    const dbInsert = await getDb();
    if (!dbInsert) throw new Error('geen databaseverbinding');
    conn = await dbInsert.getConnection();
    await conn.beginTransaction();
    const [sRijen] = await conn.execute('SELECT status, aangemaakt FROM sessions WHERE sessie_id = ? FOR UPDATE', [sessieId]);
    // A session older than its lifetime (or with an unreadable 'aangemaakt') gets no new nonce, with the same
    // answer as a session that is not pending. The tap path needs no age check of its own: without a new
    // nonce (120 s) an old session cannot be completed.
    const sessieTeOud = sRijen.length > 0 && !(Date.now() - Number(sRijen[0].aangemaakt) <= SESSIE_TTL_MS);
    if (!sRijen.length || sRijen[0].status !== 'pending' || sessieTeOud) {
      weigering = 'SESSIE_NIET_PENDING';
    } else {
      const [openRijen] = await conn.execute(
        "SELECT 1 FROM nonces WHERE sessie_id = ? AND doel = 'login' AND bevestigd = 0 AND expires > ? LIMIT 1",
        [sessieId, Date.now()]
      );
      if (openRijen.length) weigering = 'NONCE_AL_OPEN';
    }
    if (weigering) {
      await conn.rollback();
    } else {
      await conn.execute(
        `INSERT INTO nonces (nonce_waarde, doel, expires, sessie_id, bevestigd, zkp_geconsumeerd, zkp_geconsumeerd_g, aangemaakt)
         VALUES (?, 'login', ?, ?, 0, 0, 0, ?)`,
        [nonce, expires, sessieId, aangemaakt]
      );
      await conn.commit();
    }
  } catch (e) {
    if (conn) {
      try { await conn.rollback(); } catch (rollbackFout) { rollbackMislukt = true; console.error('S49 rollback-fout (genegeerd):', foutCategorie(rollbackFout)); }
    }
    return res.status(503).json({ ok: false, reden: 'DATABASE_NIET_BEREIKBAAR' });
  } finally {
    if (conn) geefVerbindingTerug(conn, rollbackMislukt);
  }
  if (weigering) return res.status(403).json({ ok: false, reden: weigering });
  res.json({ nonce, expires, geldigSeconds: 120 });
}));

// Polled by the browser after the tap. 'toestand' is only reported for login nonces.
app.get('/api/nonce-status/:nonce', veiligeRoute('nonce-status', 503, { ok: false, reden: 'Databank tijdelijk niet bereikbaar' }, async (req, res) => {
  let rijen;
  try {
    const dbStatus = await getDb();
    if (!dbStatus) return res.status(503).json({ ok: false, reden: 'Databank tijdelijk niet bereikbaar' });
    [rijen] = await dbStatus.execute(
      `SELECT n.expires, n.bevestigd, n.doel, s.status AS sessie_status, s.verificatie_poort
         FROM nonces n
         LEFT JOIN sessions s ON s.sessie_id = n.sessie_id
        WHERE n.nonce_waarde = ?`,
      [req.params.nonce]
    );
  } catch (e) {
    return res.status(503).json({ ok: false, reden: 'Databank tijdelijk niet bereikbaar' });
  }
  const entry = rijen[0];
  if (!entry) return res.json({ ok: false, reden: 'Nonce onbekend' });
  const verlopen = Date.now() > Number(entry.expires);
  const extra = entry.doel === 'login'
    ? { toestand: entry.sessie_status === 'geldig'                            ? 'afgerond'
                : (entry.bevestigd && entry.verificatie_poort !== 'geldig')   ? 'geweigerd'
                : verlopen                                                    ? 'verlopen'
                :                                                               'wacht' }
    : {};
  if (verlopen) return res.json({ ok: false, reden: 'Verlopen', ...extra });
  res.json({ ok: !!entry.bevestigd, ...extra });
}));

// ── Login proof (circuit w_verificatie; public signals [N1, C, N2]) ──────────
// Order of checks: session exists -> N2 is an issued, unexpired login nonce of this session ->
// C equals poseidon_c of the session's account -> N2 not yet consumed -> shape -> groth16.verify
// -> consume N2 (compare-and-swap) -> write the outcome to the gate (only while pending).
app.post('/api/zkp/verifieer-login', veiligeRoute('verifieer-login', 503, { ok: false, uitkomst: 'database_niet_bereikbaar', error: 'Databank tijdelijk niet bereikbaar' }, async (req, res) => {
  const { sessieId, proof, publicSignals, vkeyHash } = req.body;

  let sessieVoorEigendomBestaat = false;
  let sessieComm = null;
  if (sessieId) {
    const sessieBestaatResultaat = await haalSessieVeld(sessieId, ['sessie_id', 'comm']);
    if (sessieBestaatResultaat.fout === 'DATABASE_NIET_BEREIKBAAR') {
      return res.status(503).json({ ok: false, uitkomst: 'database_niet_bereikbaar', error: 'Databank tijdelijk niet bereikbaar' });
    }
    sessieVoorEigendomBestaat = sessieBestaatResultaat.ok === true;
    if (sessieVoorEigendomBestaat) sessieComm = sessieBestaatResultaat.sessie.comm;
  }

  const n2Kandidaat = Array.isArray(publicSignals) && typeof publicSignals[2] === 'string' && /^[0-9]+$/.test(publicSignals[2])
    ? publicSignals[2]
    : null;
  let eigendomBevestigd = false;
  let n2Entry = null;
  let n2NonceHex = null;
  if (sessieVoorEigendomBestaat && n2Kandidaat) {
    n2NonceHex = decimaalNaarNonceHex(n2Kandidaat);
    try {
      const dbEigendom = await getDb();
      if (!dbEigendom) {
        return res.status(503).json({ ok: false, uitkomst: 'database_niet_bereikbaar', error: 'Databank tijdelijk niet bereikbaar' });
      }
      const [rijen] = await dbEigendom.execute(
        'SELECT nonce_waarde, expires, zkp_geconsumeerd, bevestigd FROM nonces WHERE nonce_waarde = ? AND doel = ? AND sessie_id = ?',
        [n2NonceHex, 'login', sessieId]
      );
      // A nonce already closed by a tap (bevestigd = 1) counts as not owned, with the same answer as an unknown
      // or expired nonce: a proof only counts on an open nonce.
      if (rijen.length && Date.now() <= Number(rijen[0].expires) && Number(rijen[0].bevestigd) === 0) {
        eigendomBevestigd = true;
        n2Entry = rijen[0];
      }
    } catch (e) {
      return res.status(503).json({ ok: false, uitkomst: 'database_niet_bereikbaar', error: 'Databank tijdelijk niet bereikbaar' });
    }
  }
  if (!eigendomBevestigd) {
    return res.status(403).json({ ok: false, uitkomst: 'sessie_niet_gekoppeld', error: 'sessieId niet gekoppeld aan de meegestuurde N2' });
  }

  // C ownership: the C in the proof must be the stored poseidon_c of this session's account.
  // A missing credential, a NULL C and a different C all get the same external answer.
  let credentialGevonden = false;
  if (sessieComm) {
    try {
      const dbCOwnership = await getDb();
      if (!dbCOwnership) {
        return res.status(503).json({ ok: false, uitkomst: 'database_niet_bereikbaar', error: 'Databank tijdelijk niet bereikbaar' });
      }
      const [credRijen] = await dbCOwnership.execute('SELECT 1 FROM credentials WHERE commitment = ?', [sessieComm]);
      credentialGevonden = credRijen.length > 0;
    } catch (e) {
      return res.status(503).json({ ok: false, uitkomst: 'database_niet_bereikbaar', error: 'Databank tijdelijk niet bereikbaar' });
    }
  }
  const cKandidaat = Array.isArray(publicSignals) ? publicSignals[1] : undefined;
  const poseidonCWaarde = credentialGevonden ? await haalPoseidonC(sessieComm) : null;
  const cOwnershipBevestigd = poseidonCWaarde !== null && poseidonCWaarde !== undefined && poseidonCWaarde === cKandidaat;
  if (!cOwnershipBevestigd) {
    return res.status(403).json({ ok: false, reden: 'credential_niet_gekoppeld' });
  }

  // Early refusal of an already consumed N2 (the authoritative check is the CAS below).
  if (n2Entry.zkp_geconsumeerd) {
    return res.status(409).json({ ok: false, uitkomst: 'n_g_al_gebruikt', error: 'N_G_AL_GEBRUIKT' });
  }

  const magGetalZijn = (v) => typeof v === 'number' && Number.isFinite(v) && v >= 0;
  const clientGenTijdMs = magGetalZijn(req.body.clientGenTijdMs) ? req.body.clientGenTijdMs : null;
  const clientVerifTijdMs = magGetalZijn(req.body.clientVerifTijdMs) ? req.body.clientVerifTijdMs : null;
  // null = client sent no vkeyHash; true/false = full 64-character comparison.
  const vkeyMatch = typeof vkeyHash === 'string' && vkeyHash.length > 0
    ? (vkeyHash === W_VERIFICATIE_VKEY_HASH)
    : null;
  const vkeyInfoConsole = 'serverVkeyHash: ' + W_VERIFICATIE_VKEY_HASH +
    // The client-sent value itself is never logged (R10): it is unbounded client text; vkeyMatch says whether it matched.
    ' | clientVkeyHash: ' + (typeof vkeyHash === 'string' && vkeyHash.length > 0 ? '(niet gelogd)' : '(ontbreekt)') +
    ' | vkeyMatch: ' + vkeyMatch +
    ' | processStartId: ' + PROCESS_START_ID +
    ' | clientGenTijdMs: ' + (clientGenTijdMs ?? '(ontbreekt)') +
    ' | clientVerifTijdMs: ' + (clientVerifTijdMs ?? '(ontbreekt)');

  if (!proof || !publicSignals) {
    zkpVergelijkTelling.malformed++;
    const poortM1 = await zetVerificatiePoort(sessieId, 'malformed');
    console.log('[ZKP server-verif]', '→ MALFORMED (proof/publicSignals ontbreken) | poortGeschreven:', poortM1.toegepast, '|', vkeyInfoConsole);
    return res.status(400).json({ ok: false, uitkomst: 'malformed', error: 'proof en publicSignals verplicht', vkeyMatch });
  }
  const vormfout = zkpInputVormcheck(proof, publicSignals, W_VERIFICATIE_VKEY.nPublic);
  if (vormfout) {
    zkpVergelijkTelling.malformed++;
    const poortM2 = await zetVerificatiePoort(sessieId, 'malformed');
    console.log('[ZKP server-verif]', '→ MALFORMED (' + vormfout + ') | poortGeschreven:', poortM2.toegepast, '|', vkeyInfoConsole);
    return res.status(400).json({ ok: false, uitkomst: 'malformed', error: vormfout, vkeyMatch });
  }
  const verifT0 = performance.now();
  try {
    const geldig = await groth16.verify(W_VERIFICATIE_VKEY, publicSignals, proof);
    if (geldig) {
      // Consume N2 exactly once; the UPDATE is the re-check for concurrent requests. It also re-checks that the
      // nonce is still open and unexpired, since the lookup above ran before groth16.verify.
      let casResultaat;
      try {
        const dbConsumeerN2 = await getDb();
        [casResultaat] = dbConsumeerN2
          ? await dbConsumeerN2.execute('UPDATE nonces SET zkp_geconsumeerd = 1 WHERE nonce_waarde = ? AND zkp_geconsumeerd = 0 AND bevestigd = 0 AND expires >= ?', [n2NonceHex, Date.now()])
          : [{ affectedRows: 0 }];
      } catch (dbFout) {
        return res.status(503).json({ ok: false, uitkomst: 'database_niet_bereikbaar', error: 'Databank tijdelijk niet bereikbaar' });
      }
      if (casResultaat.affectedRows === 0) {
        return res.status(409).json({ ok: false, uitkomst: 'n_g_al_gebruikt', error: 'N_G_AL_GEBRUIKT' });
      }
    }
    const serverVerifTijdMs = Math.round(performance.now() - verifT0);
    const uitkomst = geldig ? 'geldig' : 'ongeldig';
    zkpVergelijkTelling[uitkomst]++;
    const poortResultaat = await zetVerificatiePoort(sessieId, uitkomst);
    if (poortResultaat.reden === 'SESSIE_NIET_PENDING') {
      console.log('[ZKP server-verif]', '→ GEWEIGERD (sessie niet pending), poort ongewijzigd |', vkeyInfoConsole);
      return res.status(409).json({ ok: false, uitkomst: 'sessie_niet_pending', error: 'SESSIE_NIET_PENDING', vkeyMatch });
    }
    // The outcome was not written to the gate (database error): the client must not be told 'geldig' or
    // 'ongeldig', because the session will not act on it. Fail-closed answer of this route. A consumed N2
    // stays consumed; the browser starts a new login for a new nonce.
    if (poortResultaat.toegepast !== true) {
      console.log('[ZKP server-verif]', '→', uitkomst.toUpperCase(), 'maar poort niet geschreven (' + poortResultaat.reden + ') → 503');
      return res.status(503).json({ ok: false, uitkomst: 'database_niet_bereikbaar', error: 'Databank tijdelijk niet bereikbaar' });
    }
    console.log('[ZKP server-verif]', '→', uitkomst.toUpperCase(), '| telling:', zkpVergelijkTelling, '|', vkeyInfoConsole, '| serverVerifTijdMs:', serverVerifTijdMs);
    res.json({ ok: true, uitkomst, geldig, vkeyMatch });
  } catch (e) {
    // Inputs of the right shape that are still not valid curve points: 'malformed'.
    const serverVerifTijdMs = Math.round(performance.now() - verifT0);
    zkpVergelijkTelling.malformed++;
    const poortM3 = await zetVerificatiePoort(sessieId, 'malformed');
    console.log('[ZKP server-verif]', '→ MALFORMED (onverwachte fout: ' + foutCategorie(e) + ') | poortGeschreven:', poortM3.toegepast, '|', vkeyInfoConsole, '| serverVerifTijdMs:', serverVerifTijdMs);
    res.status(400).json({ ok: false, uitkomst: 'malformed', error: 'Ongeldig bewijsformaat', vkeyMatch });
  }
}));

// ── Session ─────────────────────────────────────────────────────────────────
// A session counts as valid when its status is 'geldig' and it was created at most 24 h ago.
app.post('/api/sessie-check', veiligeRoute('sessie-check', 503, { geldig: false }, async (req, res) => {
  const { sessieId } = req.body;
  const sessieResultaat = await haalSessieVeld(sessieId, ['status', 'comm', 'aangemaakt']);
  if (sessieResultaat.fout === 'DATABASE_NIET_BEREIKBAAR') return res.status(503).json({ geldig: false });
  const sess = sessieResultaat.ok ? sessieResultaat.sessie : null;
  // An unreadable 'aangemaakt' counts as too old.
  const sessieTeOud = !!sess && !(Date.now() - Number(sess.aangemaakt) <= SESSIE_TTL_MS);
  if (!sess || sess.status !== 'geldig' || sessieTeOud) return res.status(401).json({ geldig: false });
  res.json({ geldig: true, commitment: sess.comm, tagId: users.get(sess.comm)?.tagId || null });
}));

app.post('/api/logout', veiligeRoute('logout', 500, { success: false }, async (req, res) => {
  const { sessieId } = req.body;
  const verwijderResultaat = await verwijderSessie(sessieId);
  if (verwijderResultaat.fout) {
    console.error('logout: sessie verwijderen mislukt:', verwijderResultaat.fout);
    return res.status(500).json({ success: false });
  }
  res.json({ success: true });
}));

// ═══════════════════════════════════════════════════════════════════════════
// 8. G proof (circuit w_verificatie_g; public signals [N_G, G, X]).
//    Outside the A chain, touches PrismID, no effect on the session: this route never
//    writes verificatie_poort or the session status. Kept on purpose while B is in development.
// ═══════════════════════════════════════════════════════════════════════════
const ZKP_G_MALFORMED_LOG = join(__dirname, 'tmp', 'zkp-g-malformed.log');
const ZKP_G_MALFORMED_LOG_MAX_BYTES = 5 * 1024 * 1024;
function zkpGLokaleTijd(d) {
  const p = n => String(n).padStart(2, '0');
  const offsetMin = -d.getTimezoneOffset();
  const teken = offsetMin >= 0 ? '+' : '-';
  const o = Math.abs(offsetMin);
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}${teken}${p(Math.floor(o / 60))}:${p(o % 60)}`;
}
// Appends one line about a malformed G request: time and category (check) only. No session id,
// nonce, commitment or proof parts. Rotates once to .1 above 5 MB.
async function logZkpGMalformed(check) {
  try {
    const regel = { tijd: zkpGLokaleTijd(new Date()), check };
    try {
      const s = await stat(ZKP_G_MALFORMED_LOG);
      if (s.size > ZKP_G_MALFORMED_LOG_MAX_BYTES) await rename(ZKP_G_MALFORMED_LOG, ZKP_G_MALFORMED_LOG + '.1').catch(() => {});
    } catch (e) { /* file does not exist yet */ }
    await appendFile(ZKP_G_MALFORMED_LOG, JSON.stringify(regel) + '\n');
  } catch (e) { /* logging must not affect the response */ }
}

app.post('/api/zkp/verifieer-g', veiligeRoute('verifieer-g', 503, { ok: false, uitkomst: 'database_niet_bereikbaar', error: 'Databank tijdelijk niet bereikbaar' }, async (req, res) => {
  const { sessieId, proof, publicSignals } = req.body;

  let sessieVoorEigendomGBestaat = false;
  if (sessieId) {
    const sessieBestaatResultaatG = await haalSessieVeld(sessieId, ['sessie_id']);
    if (sessieBestaatResultaatG.fout === 'DATABASE_NIET_BEREIKBAAR') {
      return res.status(503).json({ ok: false, uitkomst: 'database_niet_bereikbaar', error: 'Databank tijdelijk niet bereikbaar' });
    }
    sessieVoorEigendomGBestaat = sessieBestaatResultaatG.ok === true;
  }
  // X (publicSignals[2]) must be an issued, unexpired login nonce of this session.
  const xKandidaat = Array.isArray(publicSignals) && typeof publicSignals[2] === 'string' && /^[0-9]+$/.test(publicSignals[2])
    ? publicSignals[2]
    : null;
  let eigendomBevestigdG = false;
  let gEntry = null;
  let xNonceHex = null;
  if (sessieVoorEigendomGBestaat && xKandidaat) {
    xNonceHex = decimaalNaarNonceHex(xKandidaat);
    try {
      const dbEigendomG = await getDb();
      if (!dbEigendomG) {
        return res.status(503).json({ ok: false, uitkomst: 'database_niet_bereikbaar', error: 'Databank tijdelijk niet bereikbaar' });
      }
      const [rijenG] = await dbEigendomG.execute(
        'SELECT nonce_waarde, expires, zkp_geconsumeerd_g FROM nonces WHERE nonce_waarde = ? AND doel = ? AND sessie_id = ?',
        [xNonceHex, 'login', sessieId]
      );
      if (rijenG.length && Date.now() <= Number(rijenG[0].expires)) {
        eigendomBevestigdG = true;
        gEntry = rijenG[0];
      }
    } catch (e) {
      return res.status(503).json({ ok: false, uitkomst: 'database_niet_bereikbaar', error: 'Databank tijdelijk niet bereikbaar' });
    }
  }
  if (!eigendomBevestigdG) {
    return res.status(403).json({ ok: false, uitkomst: 'sessie_niet_gekoppeld', error: 'sessieId niet gekoppeld aan de meegestuurde X' });
  }
  if (gEntry.zkp_geconsumeerd_g) {
    return res.status(409).json({ ok: false, uitkomst: 'g_al_gebruikt', error: 'G_AL_GEBRUIKT' });
  }
  if (!proof || !publicSignals) {
    res.status(400).json({ ok: false, uitkomst: 'malformed', error: 'proof en publicSignals verplicht' });
    res.on('finish', () => logZkpGMalformed('ONTBREEKT'));
    return;
  }
  const vormfoutG = zkpInputVormcheck(proof, publicSignals, W_VERIFICATIE_G_VKEY.nPublic);
  if (vormfoutG) {
    res.status(400).json({ ok: false, uitkomst: 'malformed', error: vormfoutG });
    res.on('finish', () => logZkpGMalformed('VORMFOUT'));
    return;
  }
  try {
    const geldigG = await groth16.verify(W_VERIFICATIE_G_VKEY, publicSignals, proof);
    if (geldigG) {
      // Consume X for the G path exactly once (own flag, independent of the login proof).
      let casResultaatG;
      try {
        const dbConsumeerG = await getDb();
        [casResultaatG] = dbConsumeerG
          ? await dbConsumeerG.execute('UPDATE nonces SET zkp_geconsumeerd_g = 1 WHERE nonce_waarde = ? AND zkp_geconsumeerd_g = 0', [xNonceHex])
          : [{ affectedRows: 0 }];
      } catch (dbFout) {
        return res.status(503).json({ ok: false, uitkomst: 'database_niet_bereikbaar', error: 'Databank tijdelijk niet bereikbaar' });
      }
      if (casResultaatG.affectedRows === 0) {
        return res.status(409).json({ ok: false, uitkomst: 'g_al_gebruikt', error: 'G_AL_GEBRUIKT' });
      }
    }
    const uitkomstG = geldigG ? 'geldig' : 'ongeldig';
    console.log('[ZKP-G server-verif]', '→', uitkomstG.toUpperCase());
    res.json({ ok: true, uitkomst: uitkomstG, geldig: geldigG });
  } catch (e) {
    res.status(400).json({ ok: false, uitkomst: 'malformed', error: 'Ongeldig bewijsformaat' });
    res.on('finish', () => logZkpGMalformed('VERIFY_EXCEPTION'));
  }
}));

// ═══════════════════════════════════════════════════════════════════════════
// 9. Static routes and start-up
// ═══════════════════════════════════════════════════════════════════════════
app.get('/', (req, res) => {
  res.sendFile(join(__dirname, 'public', 'onderhoud.html'));
});

// Anything no route and no static file answered: a fixed JSON 404 that does not repeat the path or the URL.
// Registered after all routes and express.static, before the error handler. The tap host keeps its own
// empty 404 (tap-route.mjs answers it before this point).
app.use((req, res) => {
  res.status(404).json({ error: 'Niet gevonden' });
});

// Errors that reach Express itself (body parsing, URL decoding, a missing file, anything a route passes
// on): a fixed JSON answer instead of Express's HTML page, which outside NODE_ENV=production carries the
// stack and disk paths. The status stays the one Express would have used: the 4xx status the error
// carries (body-parser: 400 bad JSON, 413 too large, 415 charset/encoding; router: 400 bad
// percent-encoding; static files: 404), otherwise 500. The answer never holds the stack, a path, the
// error message or submitted content; the log gets the status and the error category only.
// Registered after all routes.
// Express recognises an error handler by its four parameters, so next stays in the signature.
app.use((err, req, res, next) => {
  let status = 500;
  try {
    const s = err && typeof err === 'object' ? (err.status ?? err.statusCode) : undefined;
    if (Number.isInteger(s) && s >= 400 && s <= 499) status = s;
  } catch (leesFout) { /* status stays 500 */ }
  console.error('[http] verzoekfout ' + status + ':', foutCategorie(err));
  // Express closes the connection itself when the answer had already started.
  if (res.headersSent) return next(err);
  const antwoord = status === 413 ? { error: 'Verzoek te groot' }
    : status === 404 ? { error: 'Niet gevonden' }
    : status < 500 ? { error: 'Ongeldig verzoek' }
    : FOUT_INTERN;
  try { res.status(status).json(antwoord); } catch (antwoordFout) { /* connection already gone */ }
});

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
process.on('unhandledRejection', (reden) => {
  try { logProcesFout('unhandledRejection', reden); } finally { process.exit(1); }
});
process.on('uncaughtException', (e) => {
  try { logProcesFout('uncaughtException', e); } finally { process.exit(1); }
});

// Connect once before listening, as the reference version did, so the start-up log shows
// 'Database verbonden' or 'Database fout'. getDb never throws; without a database the server
// still starts and the routes answer fail-closed.
await getDb();
app.listen(PORT, '127.0.0.1', () => console.log('PrismPass v3 op poort ' + PORT));
export default app;
