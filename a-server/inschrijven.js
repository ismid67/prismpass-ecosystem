// Minimale client voor /inschrijven: aftelling, passkeystap, annuleren.
(() => {
  const $ = (id) => document.getElementById(id);
  const b64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0));
  const naarB64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const teksten = { passkey: 'Create your passkey.', tik2: 'Now tap your tag once more.', geen: 'No active enrolment. Start again with a tap.' };
  let rest = 0;
  async function ververs() {
    try {
      const r = await fetch('/api/inschrijving/status', { credentials: 'same-origin', cache: 'no-store' });
      const s = await r.json();
      $('fase').textContent = teksten[s.fase] || teksten.geen;
      $('passkey').hidden = s.fase !== 'passkey';
      rest = s.resterend_s | 0;
      $('aftelling').textContent = String(rest);
    } catch { $('fase').textContent = teksten.geen; }
  }
  setInterval(() => { if (rest > 0) { rest -= 1; $('aftelling').textContent = String(rest); } }, 1000);
  setInterval(ververs, 5000);
  ververs();
  $('passkey').addEventListener('click', async () => {
    try {
      const r = await fetch('/api/inschrijving/passkey-begin', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: '{}' });
      if (!r.ok) return ververs();
      const { options: o, tagId, wPrfSalt } = await r.json();
      const cred = await navigator.credentials.create({ publicKey: {
        ...o, challenge: b64u(o.challenge), user: { ...o.user, id: b64u(o.user.id) },
        excludeCredentials: (o.excludeCredentials || []).map((c) => ({ ...c, id: b64u(c.id) })) } });
      const response = { id: cred.id, rawId: naarB64u(cred.rawId), type: cred.type,
        response: { clientDataJSON: naarB64u(cred.response.clientDataJSON), attestationObject: naarB64u(cred.response.attestationObject),
          transports: cred.response.getTransports ? cred.response.getTransports() : [] },
        clientExtensionResults: cred.getClientExtensionResults() };
      // D4 (A-pad): tweede ceremonie met PRF over de zojuist gemaakte passkey (webauthn-crypto.js), daarna
      // C = Poseidon(W, N1). W verlaat de browser nooit; alleen C gaat mee. Lukt PRF niet: geen complete (fail-closed).
      const wBytes = await haalWPrfOutput(cred.rawId, wPrfHexNaarBytes(wPrfSalt));
      const c = poseidon2(wNaarVeldelement(wBytes), tagIdNaarVeldelement(tagId)).toString(10);
      await fetch('/api/inschrijving/passkey-complete', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ response, c }) });
    } catch { /* generieke afhandeling: status opnieuw lezen */ }
    ververs();
  });
  $('annuleer').addEventListener('click', async () => {
    await fetch('/api/inschrijving/annuleer', { method: 'POST', credentials: 'same-origin' }).catch(() => {});
    ververs();
  });
})();
