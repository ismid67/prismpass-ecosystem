// Serverronde 18+: de Merkle-boom van de lijst, aan de kant van B.
// Afgeleid van een eerdere lib/merkle.mjs (bouwBoom, padVoor, rootUitPad), met één verschil:
// geen blad-functie en geen circomlibjs. Een knoop is poseidonGetagd(links, rechts, 7) uit B's eigen lib/a-crypto.mjs
// (de byte-gelijke kopie van A's webauthn-crypto.js, hash-gepind). Het blad Poseidon(C, geboortejaar, code) wordt in
// de browser berekend (besluit C2, P1); de server ziet nooit C, geboortejaar of code.
//   knoop = PoseidonEx(2,1) initialState 7 over (links, rechts)
// Lege plaatsen krijgen LEEG_BLAD = 0, zoals in de 18+-bouwmap.
import { poseidonGetagd } from './a-crypto.mjs';

export const DIEPTE = 8;                 // zoals het circuit (prismid_18plus, 2753 constraints)
export const PLAATSEN = 2 ** DIEPTE;     // 256
export const LEEG_BLAD = 0n;
export const TAG_BLAD = 6n;              // alleen ter controle van het lijstformaat; het blad zelf rekent de browser
export const TAG_KNOOP = 7n;

export const knoop = (links, rechts) => poseidonGetagd(BigInt(links), BigInt(rechts), TAG_KNOOP);

// bladeren: BigInt[] (<= 2^diepte). Geeft niveaus[0..diepte]; niveaus[diepte][0] is de Root van Merkle.
export function bouwBoom(bladeren, diepte = DIEPTE) {
  if (bladeren.length > 2 ** diepte) throw new Error('LIJST_TE_GROOT');
  let niveau = Array.from({ length: 2 ** diepte }, (_, i) => (i < bladeren.length ? BigInt(bladeren[i]) : LEEG_BLAD));
  const niveaus = [niveau];
  for (let d = 0; d < diepte; d++) {
    const volgende = [];
    for (let i = 0; i < niveau.length; i += 2) volgende.push(knoop(niveau[i], niveau[i + 1]));
    niveaus.push(volgende);
    niveau = volgende;
  }
  return niveaus;
}

export const rootVanMerkle = (niveaus) => niveaus[niveaus.length - 1][0];

// pad[i] = buur op niveau i; richting[i] = 1 als de huidige knoop rechts staat.
export function padVoor(niveaus, index) {
  const pad = [], richting = [];
  let j = index;
  for (let d = 0; d < niveaus.length - 1; d++) {
    pad.push(niveaus[d][j ^ 1]);
    richting.push(j & 1);
    j >>= 1;
  }
  return { pad, richting };
}

export function rootUitPad(bladWaarde, pad, richting) {
  let h = BigInt(bladWaarde);
  for (let i = 0; i < pad.length; i++) h = richting[i] === 1 ? knoop(pad[i], h) : knoop(h, pad[i]);
  return h;
}
