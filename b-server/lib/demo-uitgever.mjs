// Serverronde 18+: demo-uitgever (U3), een losse laag. Alleen geladen als
// CONFIG.DEMO_UITGEVER = 'aan' (server.mjs, dynamische import); bij 'uit' wordt dit bestand niet gelezen en kan het
// uit het pakket weg zonder dat de productieroutes veranderen. Routes onder één prefix (C7), achter Basic Auth (C3, nginx):
//   POST /b/demo-uitgever/blad   {blad}                -> 200 {index, root_van_merkle, pad, richting}
//                                                         (alleen het blad; nooit geboortejaar of C; clientronde: route 2)
//   POST /b/demo-uitgever/lijst  {}                    -> 200 {root_van_merkle, aantal}
//   POST /b/demo-uitgever/wissen {bevestig: "wissen"}  -> 200 {gewist: true}    (expliciete actie, C6)
// De lijst staat in één bestand in de StateDirectory van de unit (C1), in het formaat van lib/root-lezer.mjs.
// Schrijven: eerst een nieuw bestand (0600) in dezelfde map, daarna hernoemen; één bewerking tegelijk.
// Logt alleen vaste codes (DEMO_*); nooit blad, index of Root van Merkle.
import { writeFile, rename, rm } from 'node:fs/promises';
import { FORMAAT, SOORT_DEMO, MERKLE, isVeldelement, controleerLijst, maakBestandsBron } from './root-lezer.mjs';
import { PLAATSEN, bouwBoom, rootVanMerkle } from './merkle18.mjs';

export const UITGEVER = 'demo-uitgever-prismid';
export const DEMO_ROUTES = Object.freeze({ '/b/demo-uitgever/blad': 'demo-blad', '/b/demo-uitgever/lijst': 'demo-lijst',
  '/b/demo-uitgever/wissen': 'demo-wissen' });
const weiger = (code) => ({ ok: false, code });
const isoNu = (ms) => new Date(ms).toISOString();

// deps: { pad (lijstbestand), vkeySha256, lezer (root-lezer van de server), klok }
export function maakDemoUitgever({ pad, vkeySha256, lezer, klok = Date.now }) {
  const bron = maakBestandsBron(pad);
  let rij = Promise.resolve();
  const opVolgorde = (fn) => { const p = rij.then(fn, fn); rij = p.catch(() => {}); return p; };

  async function schrijf(lijst) {
    const nieuw = pad + '.nieuw';
    await writeFile(nieuw, JSON.stringify(lijst, null, 1), { mode: 0o600 });
    await rename(nieuw, pad);
  }
  function lijstVan(bladeren, nu) {
    return { formaat: FORMAAT, formaat_versie: '1.0', soort: SOORT_DEMO, uitgever: UITGEVER, ondertekening: null,
      merkle: { ...MERKLE }, circuit: { vkey_sha256: vkeySha256 }, bladeren,
      root_van_merkle: rootVanMerkle(bouwBoom(bladeren.map((b) => BigInt(b)))).toString(10),
      aangemaakt: isoNu(nu), geldig_tot: null };
  }

  const blad = (body) => opVolgorde(async () => {
    const b = body?.blad;
    if (Object.keys(body ?? {}).length !== 1 || !isVeldelement(b) || b === '0') return weiger('DEMO_BLAD_VORM');
    const nu = klok();
    let bladeren = [];
    let bestaand = null;
    try { bestaand = await bron(); } catch (e) { if (e?.code !== 'LIJST_WEG') return weiger('DEMO_OPSLAG'); }
    if (bestaand !== null) {
      // een bestaande lijst die niet klopt wordt niet overschreven (alleen wissen kan dat)
      const s = controleerLijst(bestaand, { vkeySha256, soortenToegestaan: [SOORT_DEMO], ondertekening: 'uit', nu });
      if (s.status !== 'ok') return weiger('DEMO_OPSLAG');
      bladeren = bestaand.bladeren;
    }
    if (bladeren.includes(b)) return weiger('DEMO_DUBBEL_BLAD');
    if (bladeren.length >= PLAATSEN) return weiger('DEMO_LIJST_VOL');
    try { await schrijf(lijstVan([...bladeren, b], nu)); } catch { return weiger('DEMO_OPSLAG'); }
    await lezer.ververs();
    // Clientronde 18+ (route 2): ook de Root van Merkle, het pad en de richting van deze plaats, uit de lijst zoals de
    // server hem nu heeft gelezen. Raakt het token en de challenge van 18plus-begin niet (geen db, geen opslag hier).
    const index = bladeren.length;
    const p = lezer.pad(index);
    if (!p) return weiger('DEMO_OPSLAG');
    return { ok: true, data: { index, root_van_merkle: p.root_van_merkle, pad: p.pad, richting: p.richting }, logCode: 'DEMO_OK' };
  });

  const lijst = (body) => opVolgorde(async () => {
    if (Object.keys(body ?? {}).length !== 0) return weiger('DEMO_INVOER');
    await lezer.ververs();
    const s = lezer.staat();
    if (s.status !== 'ok') return { ok: true, data: { root_van_merkle: null, aantal: 0 }, logCode: s.reden };
    const p = lezer.aantal() > 0 ? lezer.pad(0) : null;
    return { ok: true, data: { root_van_merkle: p ? p.root_van_merkle : null, aantal: lezer.aantal() }, logCode: 'DEMO_OK' };
  });

  const wissen = (body) => opVolgorde(async () => {
    if (Object.keys(body ?? {}).length !== 1 || body.bevestig !== 'wissen') return weiger('DEMO_INVOER');
    try { await rm(pad, { force: true }); } catch { return weiger('DEMO_OPSLAG'); }
    await lezer.ververs();
    return { ok: true, data: { gewist: true }, logCode: 'DEMO_OK' };
  });

  return { 'demo-blad': blad, 'demo-lijst': lijst, 'demo-wissen': wissen };
}
