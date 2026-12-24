// Challengeformaat v1 (voorstel, open).
// challenge = base64url( sha256( 0x01 || veld(label) || veld(tokenhash) || veld(service_id) || veld(willekeur) ) )
// veld(x) = 2 bytes lengte (big-endian) || x. Uitkomst: 32 bytes, base64url zonder opvulling, 43 tekens; dezelfde
// vorm als de stub, zodat challengeNaarVeldelement (a-crypto.mjs) en het B3-circuit ongewijzigd blijven.
import { createHash, randomBytes } from 'node:crypto';

export const VERSIE_V1 = 0x01;
export const LABEL_V1 = 'PrismPass/b-challenge';

function veld(buf) {
  if (!Buffer.isBuffer(buf) || buf.length > 0xffff) throw new Error('VELD');
  const l = Buffer.alloc(2);
  l.writeUInt16BE(buf.length);
  return Buffer.concat([l, buf]);
}

// Voorbeeld (preimage) als buffer; los aanroepbaar zodat een verifier de afleiding kan narekenen.
export function challengeInvoerV1({ tokenHashHex, serviceId, willekeur }) {
  if (typeof tokenHashHex !== 'string' || !/^[0-9a-f]{64}$/.test(tokenHashHex)) throw new Error('TOKENHASH');
  if (typeof serviceId !== 'string' || !/^[\x21-\x7e]{1,64}$/.test(serviceId)) throw new Error('SERVICE_ID');
  if (!Buffer.isBuffer(willekeur) || willekeur.length !== 16) throw new Error('WILLEKEUR');
  return Buffer.concat([
    Buffer.from([VERSIE_V1]),
    veld(Buffer.from(LABEL_V1, 'ascii')),
    veld(Buffer.from(tokenHashHex, 'hex')),
    veld(Buffer.from(serviceId, 'utf8')),
    veld(willekeur),
  ]);
}

export function challengeV1(invoer) {
  return createHash('sha256').update(challengeInvoerV1(invoer)).digest().toString('base64url');
}

export function maakChallengeV1({ tokenHashHex, serviceId }) {
  return challengeV1({ tokenHashHex, serviceId, willekeur: randomBytes(16) });
}
