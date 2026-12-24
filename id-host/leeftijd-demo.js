'use strict';
(function () {
  const TIJDBALK_TOTAAL_S = 80;
  const LAATSTE_START_S = 30;
  const T0_PERF = performance.now();
  const T0_DATUM = Date.now();
  const DREMPEL_PAGINA = 19;
  const PAD_BEGIN = '/b/18plus-begin';
  const PAD_COMPLETE = '/b/18plus-complete';
  const PAD_BLAD = '/b/demo-uitgever/blad';
  const PAD_WASM = '/zk/prismid_18plus.wasm';
  const PAD_ZKEY = '/zk/prismid_18plus_final.zkey';
  const INTEGRITEIT_WASM = 'sha256-DcDak/Gr3GxJW0Joeo0rpnxPW9RKvmm0M+qo6SHfX+k=';
  const INTEGRITEIT_ZKEY = 'sha256-D7ULlhR9c+yUZnmKdVMz3UC7TxL4LHbbEuk7hFs3N4A=';
  const BIBLIOTHEKEN = [
    ['/webauthn-crypto.js', 'sha256-rlYfmY/LqRwlFYYM35VXdfjonumcZ2/bP4Rw2G9nQwU='],
    ['/snarkjs.min.js', 'sha256-P2G72awKEBc5AurvZbUQ+k6aLAV/dZx/GKbQRGsg/QY='],
    ['/prismid-poseidon3.js', 'sha256-/xzoqllXJWadyZZa5hs44DxtCW0BByrAdpWXqs0e5RU='],
  ];
  const TIJDSLIMIET_MS = 20000;
  const FRAGMENT = /^#t=([A-Za-z0-9_-]{43})(?:&a=([^&]*))?$/;
  const AANKOMST = /^[0-9]{10,14}$/;
  const AANKOMST_TOEKOMST_MS = 2000;
  const AANKOMST_OUD_MS = 120000;
  const B64U_43 = /^[A-Za-z0-9_-]{43}$/;
  const B64U = /^[A-Za-z0-9_-]{1,1024}$/;
  const HEX64 = /^[0-9a-f]{64}$/;
  const VELD = /^[0-9]{1,77}$/;
  const LEEFTIJD = /^[1-9][0-9]{0,2}$/;
  const TAG_S = 3n, TAG_BLAD = 6n, DIEPTE = 8;
  const LOKAAL_MS = 400;
  const T = {
    bezig: 'Checking…',
    stap1: 'Connecting to PrismPass verification: confirm with your passkey (fingerprint, face or screen lock).',
    stap2: 'Making the proof in your browser…',
    stap3: 'PrismID is checking the proof…',
    ja: 'Yes. PrismID confirms: this number is 19 or higher.',
    niet: 'Not confirmed that this number is 19 or higher.',
    nietToelichting: 'No proof could be made, so PrismID was not asked. The number you enter stays in your browser.',
    afgewezen: 'PrismID does not confirm this: the proof is invalid or has expired.',
    ongeldig: 'This is not a valid age.',
    geen: 'No confirmation received.',
    geenToelichting: 'The request did not complete. Please try again.',
    rest: (n) => `About ${n} ${n === 1 ? 'second' : 'seconds'} left to start.`,
    verlopen: 'The connection with PrismPass verification has expired. Go back to your profile and press the button again.',
    gebruikt: 'This connection has been used. Would you like to try again? Go back to your profile and press the button again.',
    geenKoppeling: 'No active connection. Go to your profile and press the button again.',
  };
  const el = (id) => document.getElementById(id);

  let token = null;
  let verstrekenBijLaden = 0;
  {
    const m = FRAGMENT.exec(location.hash);
    if (location.hash !== '') history.replaceState(null, '', location.pathname);
    token = m ? m[1] : null;
    if (m && m[2] !== undefined) {
      const verschil = AANKOMST.test(m[2]) ? T0_DATUM - Number(m[2]) : NaN;
      verstrekenBijLaden = verschil >= -AANKOMST_TOEKOMST_MS && verschil <= AANKOMST_OUD_MS ? Math.max(0, verschil) / 1000 : Infinity;
    }
  }

  function laadScript(pad, integriteit) {
    return new Promise((ok, fout) => {
      const s = document.createElement('script');
      s.src = pad;
      s.integrity = integriteit;
      s.async = false;
      s.onload = () => ok();
      s.onerror = () => fout(new Error('x'));
      (document.head || document.documentElement).appendChild(s);
    });
  }
  async function laadBytes(pad, integriteit) {
    const r = await fetch(pad, { credentials: 'omit', redirect: 'error', integrity: integriteit });
    if (!r.ok) throw new Error('x');
    return new Uint8Array(await r.arrayBuffer());
  }
  const stilVangen = (p) => { if (p) p.catch(() => {}); return p; };
  const bibliotheken = token === null ? null
    : stilVangen(BIBLIOTHEKEN.reduce((v, [pad, i]) => v.then(() => laadScript(pad, i)), Promise.resolve()));
  const bestanden = token === null ? null
    : stilVangen(Promise.all([laadBytes(PAD_WASM, INTEGRITEIT_WASM), laadBytes(PAD_ZKEY, INTEGRITEIT_ZKEY)]));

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
  async function post(pad, body, credentials) {
    const ac = new AbortController();
    const klok = setTimeout(() => ac.abort(), TIJDSLIMIET_MS);
    try {
      const r = await fetch(pad, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
        cache: 'no-store', credentials, redirect: 'error', signal: ac.signal });
      return { status: r.status, tekst: await r.text() };
    } catch (e) {
      return null;
    } finally {
      clearTimeout(klok);
    }
  }
  const leesJson = (t) => { try { const o = JSON.parse(t); return o && typeof o === 'object' && !Array.isArray(o) ? o : null; } catch (e) { return null; } };
  async function zonderConsole(fn) {
    const namen = ['log', 'info', 'warn', 'error', 'debug', 'trace'];
    const oud = {};
    for (const n of namen) { oud[n] = console[n]; console[n] = () => {}; }
    try { return await fn(); } finally { for (const n of namen) console[n] = oud[n]; }
  }
  function teLaag(leeftijd, jaar, drempel) {
    const geboortejaar = jaar - leeftijd;
    return !(jaar - geboortejaar >= drempel);
  }

  const inBeeld = () => el('antwoord').scrollIntoView({ block: 'nearest' });
  function toonBezig(plek) {
    const kader = el('antwoord');
    if (kader.parentNode !== el(plek)) el(plek).appendChild(kader);
    kader.className = 'antwoord';
    el('antwoord-bezig').textContent = T.bezig;
    el('antwoord-teken').textContent = '';
    el('antwoord-gebruikt').hidden = true;
    el('antwoord-gebruikt-tekst').textContent = '';
    voortgang('');
    kader.hidden = false;
    inBeeld();
  }
  function toon(soort, teken, resultaat, toelichting) {
    el('antwoord').className = 'antwoord ' + soort;
    el('antwoord-bezig').textContent = '';
    el('voortgang').textContent = '';
    el('antwoord-teken').textContent = teken;
    el('resultaat').textContent = resultaat;
    el('resultaat-toelichting').textContent = toelichting || '';
    el('uitleg').hidden = false;
    inBeeld();
  }
  const JA = () => toon('antwoord-ja', '✓', T.ja);
  const NIET = () => toon('antwoord-niet', '✕', T.niet, T.nietToelichting);
  const AFGEWEZEN = () => toon('antwoord-niet', '✕', T.afgewezen);
  const ONGELDIG = () => toon('antwoord-let-op', '!', T.ongeldig);
  const GEEN = () => toon('antwoord-let-op', '!', T.geen, T.geenToelichting);
  function voortgang(tekst) {
    el('resultaat').textContent = '';
    el('resultaat-toelichting').textContent = '';
    el('uitleg').hidden = true;
    el('voortgang').textContent = tekst;
  }

  async function poging(leeftijd, vals) {
    let W = null, wBytes = null, N1 = null, ch = null, C = null, S = null, code = null, blad = null, codeBytes = null;
    let wtns = null, bewijs = null, signalen = null, assertie = null;
    try {
      if (token === null) return 'geen';
      voortgang(T.stap1);
      const rb = await post(PAD_BEGIN, { token }, 'omit');
      if (!rb || rb.status !== 200) return 'geen';
      const b = leesJson(rb.tekst);
      const o = b ? b.options : null;
      if (!o || typeof o.challenge !== 'string' || !B64U_43.test(o.challenge) || o.rpId !== 'prismpass.nl'
          || !Array.isArray(o.allowCredentials) || o.allowCredentials.length < 1
          || !o.allowCredentials.every((c) => c && typeof c.id === 'string' && B64U.test(c.id))
          || typeof b.wPrfSalt !== 'string' || !HEX64.test(b.wPrfSalt) || typeof b.tagId !== 'string' || !HEX64.test(b.tagId)
          || !Number.isInteger(b.drempel) || b.drempel < 1 || b.drempel > 255
          || !Number.isInteger(b.huidigJaar) || b.huidigJaar < 1900 || b.huidigJaar > 4095) return 'geen';
      const chBytes = b64uNaarBytes(o.challenge);
      if (chBytes.length !== 32) return 'geen';
      const a = await navigator.credentials.get({ publicKey: {
        challenge: b64uNaarBytes(o.challenge), rpId: o.rpId,
        timeout: Number.isSafeInteger(o.timeout) && o.timeout > 0 ? o.timeout : 60000,
        userVerification: 'required',
        allowCredentials: o.allowCredentials.map((c) => ({ id: b64uNaarBytes(c.id), type: 'public-key' })),
        extensions: { prf: { eval: { first: hexNaarBytes(b.wPrfSalt) } } },
      } });
      const ext = a && typeof a.getClientExtensionResults === 'function' ? a.getClientExtensionResults() : null;
      const eerste = ext && ext.prf && ext.prf.results ? ext.prf.results.first : null;
      if (!eerste || eerste.byteLength !== 32) return 'geen';
      wBytes = new Uint8Array(eerste);
      if (teLaag(leeftijd, b.huidigJaar, b.drempel)) return 'niet';
      const geboortejaar = b.huidigJaar - leeftijd;
      await bibliotheken;
      W = wNaarVeldelement(wBytes);
      wBytes.fill(0);
      N1 = tagIdNaarVeldelement(b.tagId);
      ch = wNaarVeldelement(chBytes);
      C = poseidon2(W, N1).toString(10);
      S = poseidonGetagd(W, ch, TAG_S).toString(10);
      codeBytes = crypto.getRandomValues(new Uint8Array(32));
      code = wNaarVeldelement(codeBytes);
      codeBytes.fill(0);
      blad = poseidon3Getagd(C, geboortejaar, code, TAG_BLAD).toString(10);
      const rd = await post(PAD_BLAD, { blad }, 'same-origin');
      if (!rd || rd.status !== 200) return 'geen';
      const d = leesJson(rd.tekst);
      if (!d || !Number.isSafeInteger(d.index) || d.index < 0 || typeof d.root_van_merkle !== 'string' || !VELD.test(d.root_van_merkle)
          || !Array.isArray(d.pad) || d.pad.length !== DIEPTE || !d.pad.every((p) => typeof p === 'string' && VELD.test(p))
          || !Array.isArray(d.richting) || d.richting.length !== DIEPTE || !d.richting.every((r) => r === 0 || r === 1)) return 'geen';
      voortgang(T.stap2);
      const [wasm, zkey] = await bestanden;
      const invoer = { W, N1, geboortejaar: String(geboortejaar), code, pad: d.pad, richting: d.richting.map(String),
        C, challenge: ch, S, root_van_merkle: d.root_van_merkle, huidig_jaar: String(b.huidigJaar), drempel: String(b.drempel) };
      let gemaakt = false;
      await zonderConsole(async () => {
        try {
          wtns = { type: 'mem' };
          await snarkjs.wtns.calculate(invoer, wasm, wtns);
          const res = await snarkjs.groth16.prove(zkey, wtns, undefined, { singleThread: true });
          bewijs = res.proof;
          signalen = res.publicSignals;
          gemaakt = true;
        } catch (e) {
          gemaakt = false;
        }
      });
      if (!gemaakt) return 'niet';
      if (vals) {
        const s = bewijs.pi_a[0];
        bewijs = { ...bewijs, pi_a: [s.slice(0, -1) + String((Number(s.slice(-1)) + 1) % 10), bewijs.pi_a[1], bewijs.pi_a[2]] };
      }
      voortgang(T.stap3);
      assertie = { id: a.id, rawId: bytesNaarB64u(a.rawId), type: a.type, response: {
        clientDataJSON: bytesNaarB64u(a.response.clientDataJSON),
        authenticatorData: bytesNaarB64u(a.response.authenticatorData),
        signature: bytesNaarB64u(a.response.signature),
        userHandle: a.response.userHandle ? bytesNaarB64u(a.response.userHandle) : undefined,
      }, clientExtensionResults: {} };
      const t = token;
      if (t === null) return 'geen';
      token = null;
      const rc = await post(PAD_COMPLETE, { token: t, assertie, bewijs, publicSignals: signalen }, 'omit');
      if (!rc || rc.status !== 200) return 'geen';
      if (rc.tekst === '{"uitkomst":"geslaagd"}') return 'ja';
      if (rc.tekst === '{"uitkomst":"ongeldig_of_verlopen"}' || rc.tekst === '{"uitkomst":"geweigerd"}') return 'afgewezen';
      return 'geen';
    } catch (e) {
      return 'geen';
    } finally {
      if (wBytes) wBytes.fill(0);
      if (wtns) wtns.data = null;
      W = null; N1 = null; ch = null; C = null; S = null; code = null; blad = null; codeBytes = null;
      wtns = null; bewijs = null; signalen = null; assertie = null;
    }
  }

  function startSeconden() {
    const verstreken = verstrekenBijLaden + Math.max(performance.now() - T0_PERF, Date.now() - T0_DATUM) / 1000;
    return Math.ceil(TIJDBALK_TOTAAL_S - LAATSTE_START_S - verstreken);
  }

  function start() {
    const knoppen = ['knop-17', 'knop-19', 'knop-vrij', 'knop-vals'].map(el);
    const bedienbaar = [...knoppen, el('leeftijd')];
    let bezig = false;
    let koppeling = token === null ? 'geen' : 'loopt';
    let gemeld = Infinity;
    let tikker = null;
    let lokaal = null;
    function stopBalk(tekst) {
      if (tikker !== null) { clearInterval(tikker); tikker = null; }
      el('tijd').hidden = true;
      for (const k of bedienbaar) k.disabled = true;
      el('koppeling-tekst').textContent = tekst;
      el('koppeling').hidden = false;
    }
    function verloop() {
      koppeling = 'verlopen';
      token = null;
      stopBalk(T.verlopen);
      el('tijd-melding').textContent = T.verlopen;
    }
    function gebruikt() {
      koppeling = 'gebruikt';
      stopBalk(T.gebruikt);
      el('antwoord-gebruikt-tekst').textContent = T.gebruikt;
      el('antwoord-gebruikt').hidden = false;
      inBeeld();
    }
    function tik() {
      if (koppeling !== 'loopt') return;
      if (bezig) { el('tijd').hidden = true; return; }
      const n = startSeconden();
      if (n <= 0) { verloop(); return; }
      el('tijd-tekst').textContent = T.rest(n);
      const balk = el('tijd-balk');
      balk.max = TIJDBALK_TOTAAL_S - LAATSTE_START_S;
      balk.value = n;
      el('tijd').hidden = false;
      const drempel = n <= 10 ? 10 : n <= 30 ? 30 : Infinity;
      if (drempel < gemeld) { gemeld = drempel; el('tijd-melding').textContent = T.rest(drempel); }
    }
    if (koppeling === 'loopt') { tik(); tikker = setInterval(tik, 250); } else stopBalk(T.geenKoppeling);

    async function kies(ruw, vals, plek) {
      if (bezig || koppeling !== 'loopt') return;
      const geldig = typeof ruw === 'string' && LEEFTIJD.test(ruw) && Number(ruw) <= 120;
      const leeftijd = geldig ? Number(ruw) : 0;
      const lokaalAntwoord = !geldig ? ONGELDIG : teLaag(leeftijd, new Date().getUTCFullYear(), DREMPEL_PAGINA) ? NIET : null;
      if (lokaalAntwoord === null && startSeconden() <= 0) { verloop(); return; }
      if (lokaal !== null) { clearTimeout(lokaal); lokaal = null; }
      el('leeftijd').blur();
      toonBezig(plek);
      if (lokaalAntwoord !== null) {
        lokaal = setTimeout(() => { lokaal = null; lokaalAntwoord(); }, LOKAAL_MS);
        return;
      }
      bezig = true;
      el('tijd').hidden = true;
      for (const k of bedienbaar) k.disabled = true;
      const hadToken = token !== null;
      let u = 'geen';
      try { u = await poging(leeftijd, vals); } catch (e) { u = 'geen'; }
      if (u === 'ja') JA(); else if (u === 'niet') NIET(); else if (u === 'afgewezen') AFGEWEZEN(); else GEEN();
      bezig = false;
      if (koppeling === 'verlopen') return;
      if (hadToken && token === null) { gebruikt(); return; }
      for (const k of bedienbaar) k.disabled = false;
      tik();
    }
    window.addEventListener('pageshow', (e) => {
      if (!e || e.persisted !== true || koppeling !== 'loopt') return;
      verloop();
    });
    el('knop-17').addEventListener('click', () => kies('17', false, 'plek-snel'));
    el('knop-19').addEventListener('click', () => kies('19', false, 'plek-snel'));
    el('knop-vrij').addEventListener('click', () => kies(el('leeftijd').value, false, 'plek-zelf'));
    el('leeftijd').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); kies(el('leeftijd').value, false, 'plek-zelf'); } });
    el('knop-vals').addEventListener('click', () => kies('19', true, 'plek-vals'));
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start, { once: true });
  else start();
})();
