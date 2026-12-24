// Serverronde 18+: lezer van de lijst en de Root van Merkle, met cache.
// Opvolger van een eerdere root-lezer.mjs (die las alleen label en root_van_merkle). Deze versie
// leest het geversioneerde lijstformaat (W1) en is fail-closed: bij elke afwijking is er GEEN Root van Merkle, dus
// uitkomst uitgever_niet_bereikbaar (of ongeldig_of_verlopen bij een verlopen lijst, besluit C4). Nooit "geslaagd" bij
// een onbekend of ontbrekend veld.
// De lijst wordt niet per bewijs gelezen: ververs() leest de bron, huidig() geeft daarna de eerder gelezen Root van
// Merkle (interface van verifieer18plus: leesRoot). Een weigering geeft alleen een vaste code (staat().reden), nooit
// een waarde uit de lijst. Gooit nooit.
//
// Lijstformaat 1.x (alle velden op hoofdniveau verplicht, geen andere velden):
//   formaat         "prismid-lijst"
//   formaat_versie  "1.<sub>"            hoofdversie 1; een onbekende subversie mag als alles verder klopt
//   soort           "SIMULATED ISSUER"   moet in de toegestane lijst staan (demo aan: alleen deze; demo uit: geen)
//   uitgever        [a-z0-9-]{1,64}
//   ondertekening   null                 gereserveerd; gevuld terwijl de instelling "uit" is = weigeren
//   merkle          { hash: "poseidon-bn254", tag_blad: 6, tag_knoop: 7, diepte: 8, leeg_blad: "0" }
//   circuit         { vkey_sha256: sha256 van build/prismid_18plus_verification_key.json }
//   bladeren        veldelementen (decimaal), hoogstens 2^diepte
//   root_van_merkle veldelement, gelijk aan de herberekening uit de bladeren
//   aangemaakt      ISO-tijd UTC, niet in de toekomst
//   geldig_tot      null (gereserveerd) of ISO-tijd UTC; verstreken = ongeldig_of_verlopen (C4)
// Weigerregels (U3, W1(c)):
//   1 LIJST_FORMAAT / LIJST_VERSIE      formaat onbekend of hoofdversie onbekend
//   2 LIJST_VELD                        verplicht veld ontbreekt, verkeerd type, of onbekend veld (ook in merkle/circuit)
//   3 LIJST_HANDTEKENING_ONVERWACHT     ondertekening niet null terwijl de instelling "uit" is
//   4 LIJST_HANDTEKENING_ONTBREEKT      instelling "vereist": er is in de PoC geen gepinde sleutel en geen controle, dus
//                                       elke lijst wordt geweigerd (fail-closed)
//   5 LIJST_SOORT                       soort niet toegestaan in deze stand
//   6 LIJST_MERKLE / LIJST_CIRCUIT      merkle-parameters of vkey-hash wijken af van wat de server kent
//   7 LIJST_ROOT_ONGELIJK               herberekende Root van Merkle wijkt af
//   en: LIJST_WEG, LIJST_ONLEESBAAR, LIJST_JSON, LIJST_AANGEMAAKT, LIJST_VERLOPEN, LIJST_ONVERWACHT.
import { readFile } from 'node:fs/promises';
import { DIEPTE, PLAATSEN, TAG_BLAD, TAG_KNOOP, bouwBoom, rootVanMerkle, padVoor } from './merkle18.mjs';

export const FORMAAT = 'prismid-lijst';
export const HOOFDVERSIE = 1;
export const SOORT_DEMO = 'SIMULATED ISSUER';
export const MERKLE = Object.freeze({ hash: 'poseidon-bn254', tag_blad: Number(TAG_BLAD), tag_knoop: Number(TAG_KNOOP), diepte: DIEPTE, leeg_blad: '0' });
export const VELDEN = Object.freeze(['formaat', 'formaat_versie', 'soort', 'uitgever', 'ondertekening', 'merkle', 'circuit',
  'bladeren', 'root_van_merkle', 'aangemaakt', 'geldig_tot']);
export const MAX_BYTES = 64 * 1024;      // 256 bladeren van hoogstens 77 cijfers passen ruim

const VELD_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
export const isVeldelement = (s) => typeof s === 'string' && /^[0-9]{1,77}$/.test(s) && BigInt(s) < VELD_R;
const ISO = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{3})?Z$/;
const isoMs = (s) => (typeof s === 'string' && ISO.test(s) ? Date.parse(s) : NaN);
const isObject = (o) => !!o && typeof o === 'object' && !Array.isArray(o);
const zelfdeSleutels = (o, sleutels) => isObject(o) && Object.keys(o).length === sleutels.length && sleutels.every((k) => Object.hasOwn(o, k));

// lijst: het ingelezen object. opties: { vkeySha256, soortenToegestaan: string[], ondertekening: 'uit'|'vereist', nu }
// Geeft { status: 'ok', root, bladeren, geldigTotMs } | { status: 'verlopen', reden } | { status: 'weg', reden }.
export function controleerLijst(lijst, { vkeySha256, soortenToegestaan = [], ondertekening = 'uit', nu } = {}) {
  const weg = (reden) => ({ status: 'weg', reden });
  try {
    if (!isObject(lijst)) return weg('LIJST_VELD');
    // regel 1
    if (lijst.formaat !== FORMAAT) return weg('LIJST_FORMAAT');
    const v = typeof lijst.formaat_versie === 'string' ? /^([0-9]{1,3})\.([0-9]{1,3})$/.exec(lijst.formaat_versie) : null;
    if (!v || Number(v[1]) !== HOOFDVERSIE) return weg('LIJST_VERSIE');
    // regel 2: precies de bekende velden, elk met het goede type
    if (!zelfdeSleutels(lijst, VELDEN)) return weg('LIJST_VELD');
    if (typeof lijst.soort !== 'string' || typeof lijst.uitgever !== 'string' || !/^[a-z0-9-]{1,64}$/.test(lijst.uitgever)) return weg('LIJST_VELD');
    if (!zelfdeSleutels(lijst.merkle, Object.keys(MERKLE)) || !zelfdeSleutels(lijst.circuit, ['vkey_sha256'])) return weg('LIJST_VELD');
    if (!Array.isArray(lijst.bladeren) || !lijst.bladeren.every(isVeldelement)) return weg('LIJST_VELD');
    if (!isVeldelement(lijst.root_van_merkle)) return weg('LIJST_VELD');
    if (!Number.isFinite(isoMs(lijst.aangemaakt))) return weg('LIJST_VELD');
    if (lijst.geldig_tot !== null && !Number.isFinite(isoMs(lijst.geldig_tot))) return weg('LIJST_VELD');
    if (lijst.ondertekening !== null && !isObject(lijst.ondertekening)) return weg('LIJST_VELD');
    // regel 3 en 4
    if (ondertekening === 'vereist') return weg('LIJST_HANDTEKENING_ONTBREEKT');
    if (ondertekening !== 'uit') return weg('LIJST_ONVERWACHT');
    if (lijst.ondertekening !== null) return weg('LIJST_HANDTEKENING_ONVERWACHT');
    // regel 5
    if (!Array.isArray(soortenToegestaan) || !soortenToegestaan.includes(lijst.soort)) return weg('LIJST_SOORT');
    // regel 6
    for (const [k, w] of Object.entries(MERKLE)) if (lijst.merkle[k] !== w) return weg('LIJST_MERKLE');
    if (typeof vkeySha256 !== 'string' || !/^[0-9a-f]{64}$/.test(vkeySha256) || lijst.circuit.vkey_sha256 !== vkeySha256) return weg('LIJST_CIRCUIT');
    if (lijst.bladeren.length > PLAATSEN) return weg('LIJST_VELD');
    // tijd: aangemaakt niet in de toekomst
    if (!Number.isSafeInteger(nu) || nu < 0) return weg('LIJST_ONVERWACHT');
    if (isoMs(lijst.aangemaakt) > nu) return weg('LIJST_AANGEMAAKT');
    // regel 7: Root van Merkle opnieuw berekenen
    const bladeren = lijst.bladeren.map((b) => BigInt(b));
    const niveaus = bouwBoom(bladeren);
    if (rootVanMerkle(niveaus).toString(10) !== lijst.root_van_merkle) return weg('LIJST_ROOT_ONGELIJK');
    // C4: geldig_tot verstreken (nu >= geldig_tot) = verlopen
    const geldigTotMs = lijst.geldig_tot === null ? null : isoMs(lijst.geldig_tot);
    if (geldigTotMs !== null && !(nu < geldigTotMs)) return { status: 'verlopen', reden: 'LIJST_VERLOPEN' };
    return { status: 'ok', root: lijst.root_van_merkle, aantal: bladeren.length, niveaus, geldigTotMs };
  } catch {
    return weg('LIJST_ONVERWACHT');
  }
}

// Bron uit een bestand (de StateDirectory van de unit, besluit C1). Ontbreekt het: LIJST_WEG. Te groot of niet te lezen:
// LIJST_ONLEESBAAR. Geen JSON: LIJST_JSON. De fout draagt alleen de code.
export function maakBestandsBron(pad) {
  const fout = (code) => { const e = new Error(code); e.code = code; e.stack = code; return e; };
  return async () => {
    let buf;
    try { buf = await readFile(pad); } catch (e) { throw fout(e?.code === 'ENOENT' ? 'LIJST_WEG' : 'LIJST_ONLEESBAAR'); }
    if (buf.length > MAX_BYTES) throw fout('LIJST_ONLEESBAAR');
    try { return JSON.parse(buf.toString('utf8')); } catch { throw fout('LIJST_JSON'); }
  };
}

// bron: async () => lijst-object, of een fout. opties zoals controleerLijst, plus klok.
export function maakRootLezer(bron, { vkeySha256, soortenToegestaan = [], ondertekening = 'uit', klok = Date.now } = {}) {
  let staat = { status: 'weg', reden: 'LIJST_NIET_GELEZEN' };
  const nu = () => { const n = klok(); return Number.isSafeInteger(n) && n >= 0 ? n : -1; };
  // Een eerder geldige lijst kan intussen verlopen zijn (C4): bij elk gebruik opnieuw toetsen.
  const actueel = () => {
    if (staat.status === 'ok' && staat.geldigTotMs !== null && !(nu() < staat.geldigTotMs)) staat = { status: 'verlopen', reden: 'LIJST_VERLOPEN' };
    return staat;
  };
  async function ververs() {
    let lijst;
    try { lijst = await bron(); } catch (e) {
      staat = { status: 'weg', reden: typeof e?.code === 'string' && /^LIJST_[A-Z_]{1,40}$/.test(e.code) ? e.code : 'LIJST_ONLEESBAAR' };
      return false;
    }
    staat = controleerLijst(lijst, { vkeySha256, soortenToegestaan, ondertekening, nu: nu() });
    return staat.status === 'ok';
  }
  return {
    ververs,
    huidig: async () => (actueel().status === 'ok' ? staat.root : null),
    staat: () => { const s = actueel(); return { status: s.status, reden: s.reden ?? 'OK' }; },
    aantal: () => (actueel().status === 'ok' ? staat.aantal : 0),
    // het pad voor een plaats in de huidige lijst; null als er geen geldige lijst is of de plaats leeg is
    pad: (index) => {
      if (actueel().status !== 'ok' || !Number.isSafeInteger(index) || index < 0 || index >= staat.aantal) return null;
      const { pad, richting } = padVoor(staat.niveaus, index);
      return { root_van_merkle: staat.root, pad: pad.map((p) => p.toString(10)), richting };
    },
  };
}
