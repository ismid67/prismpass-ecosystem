// Pakket 2: het databasewachtwoord van B komt alleen uit B's eigen cnf (besluit:
// B onder een eigen OS-gebruiker). Niet uit de omgeving, de commandoregel, een unit-bestand of een pm2-dump.
// Fail-closed: ontbreekt de cnf, is hij geen gewoon bestand, niet van de gebruiker van dit proces, leesbaar of
// schrijfbaar voor groep of anderen, of ongeldig, dan een CnfFout met alleen een vaste code (nooit een regel, sleutel
// of waarde uit het bestand, nooit het pad van een link).
// Formaat: zoals het installatiescript (niet in deze repository) hem schrijft:
//   [client]
//   user=prismid_b
//   password=<door de server gegenereerd; geen witruimte, # " ' of \>
//   host=127.0.0.1
//   port=<poort>
// Alleen de sectie [client] en alleen deze vier sleutels; elke sleutel hoogstens één keer; password is verplicht.
import { openSync, fstatSync, readSync, closeSync, constants } from 'node:fs';

export class CnfFout extends Error {
  constructor(code) { super(code); this.name = 'CnfFout'; this.code = code; this.stack = `CnfFout: ${code}`; }
}

const MAX_BYTES = 4096;
const SLEUTELS = new Set(['user', 'password', 'host', 'port']);
const WAARDE = /^[\x21-\x7e]{1,256}$/;          // zichtbaar ASCII, geen witruimte
const VERBODEN = /[#"'\\]/;                      // breekt of verandert de betekenis van een optiebestand

// pad: absoluut pad van de cnf; user: de verwachte databasegebruiker. Geeft { password, port } (port: getal of
// undefined). De eigenaar moet de echte gebruiker van dit proces zijn (process.getuid()).
export function leesCnf(pad, { user } = {}) {
  const uid = typeof process.getuid === 'function' ? process.getuid() : undefined;
  if (!Number.isSafeInteger(uid)) throw new CnfFout('CNF_PLATFORM');           // eigenaar niet te controleren (Windows)
  if (typeof pad !== 'string' || !pad.startsWith('/')) throw new CnfFout('CNF_PAD');
  let fd;
  try {
    // O_NOFOLLOW: een symbolische link als laatste deel van het pad wordt niet gevolgd. O_NONBLOCK: een FIFO blokkeert
    // het openen niet (fstat weigert hem daarna). Alle controles gaan over dit ene geopende bestand (geen race).
    fd = openSync(pad, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  } catch (e) {
    throw new CnfFout(e?.code === 'ENOENT' ? 'CNF_ONTBREEKT' : e?.code === 'ELOOP' ? 'CNF_LINK' : 'CNF_NIET_LEESBAAR');
  }
  const buf = Buffer.alloc(MAX_BYTES + 1);
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw new CnfFout('CNF_GEEN_BESTAND');
    if (st.uid !== uid) throw new CnfFout('CNF_EIGENAAR');
    if ((st.mode & 0o077) !== 0) throw new CnfFout('CNF_TE_RUIM');
    if (st.size === 0 || st.size > MAX_BYTES) throw new CnfFout('CNF_ONGELDIG');
    let n = 0;
    for (;;) {
      const r = readSync(fd, buf, n, buf.length - n, null);
      if (r === 0) break;
      n += r;
      if (n > MAX_BYTES) throw new CnfFout('CNF_ONGELDIG');
    }
    return ontleed(buf.toString('utf8', 0, n), user);
  } finally {
    buf.fill(0);
    closeSync(fd);
  }
}

function ontleed(tekst, user) {
  const w = Object.create(null);
  let sectie = null;
  for (const ruw of tekst.split('\n')) {
    const r = ruw.replace(/\r$/, '').trim();
    if (r === '' || r.startsWith('#') || r.startsWith(';')) continue;
    if (r.startsWith('[')) {
      if (r !== '[client]' || sectie !== null) throw new CnfFout('CNF_ONGELDIG');
      sectie = 'client';
      continue;
    }
    if (sectie !== 'client') throw new CnfFout('CNF_ONGELDIG');
    const i = r.indexOf('=');
    if (i <= 0) throw new CnfFout('CNF_ONGELDIG');
    const k = r.slice(0, i).trim();
    const v = r.slice(i + 1).trim();
    if (!SLEUTELS.has(k) || k in w) throw new CnfFout('CNF_ONGELDIG');
    if (!WAARDE.test(v) || VERBODEN.test(v)) throw new CnfFout('CNF_ONGELDIG');
    w[k] = v;
  }
  if (!w.password) throw new CnfFout('CNF_GEEN_WACHTWOORD');
  if (w.user !== undefined && w.user !== user) throw new CnfFout('CNF_GEBRUIKER');
  if (w.host !== undefined && w.host !== '127.0.0.1') throw new CnfFout('CNF_HOST');
  let port;
  if (w.port !== undefined) {
    port = /^[1-9][0-9]{0,4}$/.test(w.port) ? Number(w.port) : NaN;
    if (!(port >= 1 && port <= 65535)) throw new CnfFout('CNF_POORT');
  }
  return { password: w.password, port };
}
