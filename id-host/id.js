'use strict';
(function () {
  const SERVICE_NAAM = 'demo-service';
  const PAD_BEGIN = '/b/brug-begin';
  const PAD_COMPLETE = '/b/brug-complete';
  const PAD_LEEFTIJD = '/leeftijd-demo.html';
  const PAD_WASM = '/zk/prismid_b3.wasm';
  const PAD_ZKEY = '/zk/prismid_b3_final.zkey';
  const INTEGRITEIT_WASM = 'sha256-2qamDZ/77OcRVRpZWm4FxEIDz1rZf4TMwlJ3nxsV6uE=';
  const INTEGRITEIT_ZKEY = 'sha256-b2HUZsV1n7to2JkHzMhwBoTsJz/p4lDBoRmqPP5cgIA=';
  const BIBLIOTHEKEN = ['/webauthn-crypto.js', '/snarkjs.min.js'];
  const FRAGMENT = /^#t=([A-Za-z0-9_-]{43})$/;
  const B64U_43 = /^[A-Za-z0-9_-]{43}$/;
  const B64U = /^[A-Za-z0-9_-]{1,1024}$/;
  const HEX64 = /^[0-9a-f]{64}$/;
  const TAG_S = 3n;
  const TEKST_START = 'Start from your PrismPass profile.';
  const TEKST_OK = 'The server accepted this step.';
  const TEKST_FOUT = 'This step could not be completed. Start again from your PrismPass profile.';
  const TEKST_GEEN_KOPPELING = 'No active connection. Go to your profile and press the button again.';
  const el = (id) => document.getElementById(id);

  let token = null;
  let aankomst = null;
  {
    const m = FRAGMENT.exec(location.hash);
    if (location.hash !== '') history.replaceState(null, '', location.pathname);
    token = m ? m[1] : null;
    aankomst = token !== null ? Date.now() : null;
  }

  function laadScript(pad) {
    return new Promise((ok, fout) => {
      const s = document.createElement('script');
      s.src = pad;
      s.async = false;
      s.onload = () => ok();
      s.onerror = () => fout(new Error('x'));
      (document.head || document.documentElement).appendChild(s);
    });
  }
  const bibliotheken = token === null ? null
    : BIBLIOTHEKEN.reduce((vorige, pad) => vorige.then(() => laadScript(pad)), Promise.resolve());
  if (bibliotheken) bibliotheken.catch(() => {});

  function start() {
    if (token === null) { el('uitkomst').textContent = TEKST_START; return; }

    const knop = el('verder');
    const knop18 = el('naar-leeftijd');
    knop.disabled = true;
    knop18.disabled = true;
    el('dienst').textContent = SERVICE_NAAM;
    el('claim').hidden = false;
    let klaar = null;
    let bestanden = null;
    let bezig = false;
    let afgerond = false;

    const b64uNaarBytes = (s) => {
      const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4));
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    };
    const bytesNaarB64u = (buf) => {
      const b = new Uint8Array(buf);
      let s = '';
      for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
      return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    };
    const hexNaarBytes = (h) => {
      const out = new Uint8Array(h.length / 2);
      for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
      return out;
    };
    const post = (pad, body) => fetch(pad, { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body), cache: 'no-store', credentials: 'omit', redirect: 'error' });
    async function laadBytes(pad, integriteit) {
      const r = await fetch(pad, { credentials: 'omit', redirect: 'error', integrity: integriteit });
      if (!r.ok) throw new Error('x');
      return new Uint8Array(await r.arrayBuffer());
    }

    function sluitAf(ok) {
      if (klaar) {
        klaar.publicKey.challenge.fill(0);
        klaar.publicKey.extensions.prf.eval.first.fill(0);
        klaar.chBytes.fill(0);
      }
      klaar = null; bestanden = null; token = null; aankomst = null;
      knop.disabled = true;
      knop.hidden = true;
      knop18.disabled = true;
      knop18.hidden = true;
      el('uitkomst').textContent = ok ? TEKST_OK : TEKST_FOUT;
      afgerond = true;
    }

    window.addEventListener('pageshow', function (e) {
      if (!e || e.persisted !== true || afgerond) return;
      if (klaar) {
        klaar.publicKey.challenge.fill(0);
        klaar.publicKey.extensions.prf.eval.first.fill(0);
        klaar.chBytes.fill(0);
      }
      klaar = null; bestanden = null; token = null; aankomst = null;
      bezig = true;
      knop.disabled = true;
      knop18.disabled = true;
      el('uitkomst').textContent = TEKST_GEEN_KOPPELING;
    });

    async function haalVooraf() {
      bestanden = Promise.all([laadBytes(PAD_WASM, INTEGRITEIT_WASM), laadBytes(PAD_ZKEY, INTEGRITEIT_ZKEY)]);
      bestanden.catch(() => {});
      const rb = await post(PAD_BEGIN, { token: token });
      if (rb.status !== 200) return null;
      if (token !== null && !bezig) knop18.disabled = false;
      const b = await rb.json();
      const o = b && typeof b === 'object' ? b.options : null;
      if (!o || typeof o.challenge !== 'string' || !B64U_43.test(o.challenge) || o.rpId !== 'prismpass.nl'
          || !Array.isArray(o.allowCredentials) || o.allowCredentials.length < 1
          || !o.allowCredentials.every((c) => c && typeof c.id === 'string' && B64U.test(c.id))
          || typeof b.wPrfSalt !== 'string' || !HEX64.test(b.wPrfSalt) || typeof b.tagId !== 'string' || !HEX64.test(b.tagId)) return null;
      const chBytes = b64uNaarBytes(o.challenge);
      if (chBytes.length !== 32) return null;
      return {
        publicKey: {
          challenge: b64uNaarBytes(o.challenge),
          rpId: o.rpId,
          timeout: Number.isSafeInteger(o.timeout) && o.timeout > 0 ? o.timeout : 60000,
          userVerification: 'required',
          allowCredentials: o.allowCredentials.map((c) => ({ id: b64uNaarBytes(c.id), type: 'public-key' })),
          extensions: { prf: { eval: { first: hexNaarBytes(b.wPrfSalt) } } },
        },
        tagId: b.tagId,
        chBytes: chBytes,
      };
    }

    async function rondAf(ceremonie, voor) {
      let W = null, N1 = null, ch = null, C = null, S = null, wtns = null, bewijs = null, signalen = null, assertie = null;
      try {
        const a = await ceremonie;
        const ext = a && typeof a.getClientExtensionResults === 'function' ? a.getClientExtensionResults() : null;
        const eerste = ext && ext.prf && ext.prf.results ? ext.prf.results.first : null;
        if (!eerste || eerste.byteLength !== 32) return false;
        const wBytes = new Uint8Array(eerste);
        W = wNaarVeldelement(wBytes);
        wBytes.fill(0);
        N1 = tagIdNaarVeldelement(voor.tagId);
        ch = wNaarVeldelement(voor.chBytes);
        C = poseidon2(W, N1).toString(10);
        S = poseidonGetagd(W, ch, TAG_S).toString(10);

        const [wasm, zkey] = await voor.bestanden;
        wtns = { type: 'mem' };
        await snarkjs.wtns.calculate({ W: W, N1: N1, C: C, challenge: ch, S: S }, wasm, wtns);
        const res = await snarkjs.groth16.prove(zkey, wtns, undefined, { singleThread: true });
        bewijs = res.proof;
        signalen = res.publicSignals;

        assertie = { id: a.id, rawId: bytesNaarB64u(a.rawId), type: a.type, response: {
          clientDataJSON: bytesNaarB64u(a.response.clientDataJSON),
          authenticatorData: bytesNaarB64u(a.response.authenticatorData),
          signature: bytesNaarB64u(a.response.signature),
          userHandle: a.response.userHandle ? bytesNaarB64u(a.response.userHandle) : undefined,
        }, clientExtensionResults: {} };
        const rc = await post(PAD_COMPLETE, { token: voor.token, assertie: assertie, bewijs: bewijs, publicSignals: signalen });
        if (rc.status !== 200) return false;
        return (await rc.text()) === '{"ok":true}';
      } catch (e) {
        return false;
      } finally {
        if (wtns) wtns.data = null;
        W = null; N1 = null; ch = null; C = null; S = null; wtns = null; bewijs = null; signalen = null; assertie = null;
      }
    }

    knop.addEventListener('click', function () {
      if (bezig || token === null || klaar === null) return;
      bezig = true;
      knop.disabled = true;
      knop18.disabled = true;
      let ceremonie;
      try { ceremonie = navigator.credentials.get({ publicKey: klaar.publicKey }); } catch (e) { ceremonie = Promise.reject(e); }
      rondAf(ceremonie, { token: token, tagId: klaar.tagId, chBytes: klaar.chBytes, bestanden: bestanden })
        .then((ok) => ok, () => false).then(sluitAf);
    });

    knop18.addEventListener('click', function () {
      if (bezig || token === null) return;
      bezig = true;
      knop.disabled = true;
      knop18.disabled = true;
      const t = token, a = aankomst;
      if (klaar) { klaar.publicKey.challenge.fill(0); klaar.publicKey.extensions.prf.eval.first.fill(0); klaar.chBytes.fill(0); }
      klaar = null; bestanden = null; token = null; aankomst = null;
      location.assign(PAD_LEEFTIJD + '#t=' + t + '&a=' + a);
    });

    requestAnimationFrame(() => setTimeout(() => {
      const voor = haalVooraf().then((v) => v, () => null);
      const bst = bestanden ? bestanden.then(() => true, () => false) : Promise.resolve(false);
      Promise.all([voor, bibliotheken.then(() => true, () => false), bst]).then(([v, bib, best]) => {
        if (token === null) return;
        if (v === null || bib !== true || best !== true) { sluitAf(false); return; }
        klaar = v;
        knop.disabled = false;
      });
    }, 0));
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start, { once: true });
  else start();
})();
