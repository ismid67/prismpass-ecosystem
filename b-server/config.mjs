// B-brug: het ene configuratiebestand. Alle tijden in milliseconden. Waarden met (C) zijn een
// voorstel uit het ontwerp; een besluit is hier een wijziging van één regel.
// Het databasewachtwoord staat hier niet. Pakket 2: het komt alleen uit B's eigen cnf (DB.cnfPad,
// eigenaar = de gebruiker van het proces, geen rechten voor groep of anderen); zie lib/cnf.mjs. Niet meer uit de omgeving.
import { isAbsolute } from 'node:path';

export const CONFIG = Object.freeze({
  TOKEN_TTL_MS: 90_000,                 // (C) levensduur van het token na uitgifte
  MAX_POGINGEN: 1,                      // (C) alleen 1 is gebouwd: één compare-and-swap; 3 vraagt een kolom `pogingen`
  SESSIE_MAX_LEEFTIJD_MS: 3_600_000,    // A-sessie telt mee tot 60 min na `aangemaakt` (instelbaar)
  EXPECTED_ORIGIN: 'https://id.prismpass.nl',
  RP_ID: 'prismpass.nl',
  SERVICE_ID: 'demo-service',           // aud van deze PoC; moet in prismid.services staan en niet ingetrokken zijn
  WEBAUTHN_TIMEOUT_MS: 60_000,          // timeout in de opties voor de browser
  OPRUIM_MARGE_MS: 300_000,             // rijen met verloopt meer dan 5 min geleden verdwijnen
  OPRUIM_INTERVAL_MS: 60_000,           // periodieke opruiming; v3.1 (P4 (7)): de enige (niet meer bij elke uitgifte)
  HOST: '127.0.0.1',
  POORT: 3101,
  BODY_MAX_BYTES: 64 * 1024,            // assertie plus Groth16-bewijs passen ruim; groter = uniforme weigering
  // Serverronde 18+. DREMPEL_18PLUS: huidig jaar - geboortejaar >= 19 (besluit, verifieer18plus).
  // DEMO_UITGEVER: 'uit' (standaard) of 'aan' (C3, C6, C7); alleen 'aan' laadt lib/demo-uitgever.mjs en zijn routes,
  // en alleen dan wordt een lijst van soort SIMULATED ISSUER aanvaard. Wijzigen = nieuwe config.mjs en een herstart.
  // LIJST_PAD: één bestand in de StateDirectory van de unit (C1). LIJST_ONDERTEKENING: 'uit' (PoC, lijst niet
  // ondertekend; een gevulde handtekening wordt geweigerd) of 'vereist' (er is nog geen gepinde sleutel: alles geweigerd).
  DREMPEL_18PLUS: 19,
  // Clientronde 18+: dit is de config van de benoemde PoC-variant (demo aan). Het productiepakket houdt 'uit'.
  DEMO_UITGEVER: 'aan',
  LIJST_PAD: '/var/lib/prismid-b/lijst-18plus.json',
  LIJST_ONDERTEKENING: 'uit',
  // v3.1 (P4 (8)): grenzen van de HTTP-server zelf (naast, niet in plaats van, limit_req in nginx). B luistert alleen op
  // 127.0.0.1 achter nginx; een verzoek duurt hier enkele honderden ms. 256 gelijktijdige verbindingen is ruim boven wat
  // de twee databasepools (elk 1 verbinding, wachtrij 8) kunnen verwerken, en begrenst geheugen en sockets.
  // keepAliveTimeout 5 s is de standaard van Node 22 en 25, nu expliciet; korter dan de keepalive_timeout van nginx
  // (standaard 60 s) hoeft niet, omdat nginx bij een gesloten upstream-verbinding een nieuwe opent.
  // maxRequestsPerSocket 100: een hergebruikte verbinding wordt na 100 verzoeken gesloten (begrenst hoe lang één
  // verbinding open blijft). headersTimeout en requestTimeout zoals v3.
  SERVER: Object.freeze({
    maxConnections: 256,
    keepAliveTimeoutMs: 5_000,
    maxRequestsPerSocket: 100,
    headersTimeoutMs: 10_000,
    requestTimeoutMs: 15_000,
  }),
  DB: Object.freeze({
    host: '127.0.0.1',
    port: 3307,                         // testopstelling; een port-regel in de cnf gaat voor (in productie: 3306)
    user: 'prismid_b',
    cnfPad: '/opt/prismid-b/geheim/prismid-b.cnf',   // pakket 2: eigenaar prismid-b, 0400 of 0600
    leesLimiet: 1,                      // aparte leespool: de procedures beginnen met COMMIT
    schrijfLimiet: 1,
    queueLimiet: 8,
    connectTimeoutMs: 2000,
    stapTijdslimietMs: 3000,
  }),
});

// Fail-closed bij een onmogelijke instelling: het proces start dan niet.
export function controleerConfig(c) {
  const posInt = (v) => Number.isSafeInteger(v) && v > 0;
  const fouten = [];
  if (!posInt(c.TOKEN_TTL_MS) || c.TOKEN_TTL_MS > 600_000) fouten.push('TOKEN_TTL_MS');
  if (c.MAX_POGINGEN !== 1) fouten.push('MAX_POGINGEN');
  if (!posInt(c.SESSIE_MAX_LEEFTIJD_MS) || c.SESSIE_MAX_LEEFTIJD_MS > 24 * 3_600_000) fouten.push('SESSIE_MAX_LEEFTIJD_MS');
  if (!/^https:\/\/[a-z0-9.-]+$/.test(c.EXPECTED_ORIGIN)) fouten.push('EXPECTED_ORIGIN');
  // v2 (H4): de host moet RP_ID zijn of een subdomein ervan (met punt); evilprismpass.nl is geen subdomein van prismpass.nl.
  let host = '';
  try { host = new URL(c.EXPECTED_ORIGIN).hostname; } catch { host = ''; }
  if (!/^[a-z0-9.-]+$/.test(c.RP_ID) || !(host === c.RP_ID || host.endsWith('.' + c.RP_ID))) fouten.push('RP_ID');
  if (!/^[\x21-\x7e]{1,64}$/.test(c.SERVICE_ID)) fouten.push('SERVICE_ID');
  if (!posInt(c.OPRUIM_MARGE_MS) || !posInt(c.OPRUIM_INTERVAL_MS) || !posInt(c.WEBAUTHN_TIMEOUT_MS)) fouten.push('OPRUIM_OF_TIMEOUT');
  if (c.HOST !== '127.0.0.1' || !posInt(c.POORT)) fouten.push('HOST_POORT');
  if (!posInt(c.BODY_MAX_BYTES)) fouten.push('BODY_MAX_BYTES');
  if (!Number.isInteger(c.DREMPEL_18PLUS) || c.DREMPEL_18PLUS < 1 || c.DREMPEL_18PLUS > 255) fouten.push('DREMPEL_18PLUS');
  if (c.DEMO_UITGEVER !== 'uit' && c.DEMO_UITGEVER !== 'aan') fouten.push('DEMO_UITGEVER');
  if (typeof c.LIJST_PAD !== 'string' || !isAbsolute(c.LIJST_PAD) || !c.LIJST_PAD.endsWith('.json')
      || c.LIJST_PAD.split(/[\\/]/).includes('..')) fouten.push('LIJST_PAD');
  if (c.LIJST_ONDERTEKENING !== 'uit' && c.LIJST_ONDERTEKENING !== 'vereist') fouten.push('LIJST_ONDERTEKENING');
  const s = c.SERVER;
  if (!s || !posInt(s.maxConnections) || !posInt(s.keepAliveTimeoutMs) || !posInt(s.maxRequestsPerSocket)
      || !posInt(s.headersTimeoutMs) || !posInt(s.requestTimeoutMs) || s.headersTimeoutMs > s.requestTimeoutMs) fouten.push('SERVER');
  return fouten;
}
