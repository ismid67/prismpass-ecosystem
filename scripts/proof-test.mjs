// Proof test for the four circuits (A, A-G, b3, 18plus) with made-up data.
// For each circuit: one valid proof that must verify, and attempts that must fail
// (wrong private value, changed public signal, and for 18plus an age below the limit).
//
// Needs: `npm ci` in circuits/ (circomlibjs) and in b-server/ (snarkjs 0.7.6).
// Run from the repository root: node scripts/proof-test.mjs
// Exit code 0 only if every expectation holds.
import { createRequire } from 'node:module';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const fromCircuits = createRequire(join(ROOT, 'circuits', 'package.json'));
const fromB = createRequire(join(ROOT, 'b-server', 'package.json'));
const { buildPoseidon } = fromCircuits('circomlibjs');
const snarkjs = fromB('snarkjs');

const p = (...parts) => join(ROOT, ...parts);
const CIRCUITS = {
  'A': { wasm: p('a-server/public/zk/w_verificatie.wasm'), zkey: p('a-server/public/zk/w_verificatie_final.zkey'), vkey: p('a-server/public/zk/w_verificatie_verification_key.json') },
  'A-G': { wasm: p('a-server/public/zk/w_verificatie_g.wasm'), zkey: p('a-server/public/zk/w_verificatie_g_final.zkey'), vkey: p('a-server/public/zk/w_verificatie_g_verification_key.json') },
  'b3': { wasm: p('id-host/zk/prismid_b3.wasm'), zkey: p('id-host/zk/prismid_b3_final.zkey'), vkey: p('b-server/build/prismid_b3_verification_key.json') },
  '18plus': { wasm: p('id-host/zk/prismid_18plus.wasm'), zkey: p('id-host/zk/prismid_18plus_final.zkey'), vkey: p('b-server/build/prismid_18plus_verification_key.json') },
};

// Deterministic made-up field elements (253 bits), so every run uses the same data.
const veld = (label) => BigInt('0x' + createHash('sha256').update('prismpass-proof-test:' + label).digest('hex')) >> 3n;

const poseidon = await buildPoseidon();
const F = poseidon.F;
const h = (inputs, initState = 0n) => F.toObject(poseidon(inputs, initState, 1));

let failures = 0;
function expect(name, ok, detail = '') {
  console.log((ok ? 'PASS ' : 'FAIL ') + name + (detail ? ' (' + detail + ')' : ''));
  if (!ok) failures++;
}

async function prove(c, input) {
  try { return await snarkjs.groth16.fullProve(input, c.wasm, c.zkey); }
  catch (e) { return { error: String(e && e.message || e).split('\n')[0].slice(0, 80) }; }
}

async function run(name, input, wrongInput, extraFailing = []) {
  const c = CIRCUITS[name];
  const vkey = JSON.parse(readFileSync(c.vkey, 'utf8'));
  const res = await prove(c, input);
  expect(`${name}: valid proof is created`, !res.error, res.error);
  if (res.error) return;
  expect(`${name}: valid proof verifies`, await snarkjs.groth16.verify(vkey, res.publicSignals, res.proof));
  const changed = res.publicSignals.slice();
  changed[changed.length - 1] = (BigInt(changed[changed.length - 1]) + 1n).toString();
  expect(`${name}: changed public signal is rejected`, !(await snarkjs.groth16.verify(vkey, changed, res.proof)));
  const bad = await prove(c, wrongInput);
  expect(`${name}: wrong private value gives no proof`, !!bad.error, bad.error || 'a proof was created');
  for (const [label, inp] of extraFailing) {
    const r = await prove(c, inp);
    expect(`${name}: ${label} gives no proof`, !!r.error, r.error || 'a proof was created');
  }
}

const W = veld('W'), N1 = veld('N1'), N2 = veld('N2'), NG = veld('N_G'), X = veld('X');
const challenge = veld('challenge'), Wwrong = veld('W-wrong');

// A: C = Poseidon(W, N1); public N1, C, N2.
const C = h([W, N1]);
await run('A', { W, N1, C, N2 }, { W: Wwrong, N1, C, N2 });

// A-G: G = PoseidonEx(2,1) with initialState 2 over (W, N_G); public N_G, G, X.
const G = h([W, NG], 2n);
await run('A-G', { W, N_G: NG, G, X }, { W: Wwrong, N_G: NG, G, X });

// b3: C as in A, S = PoseidonEx(2,1) with initialState 3 over (W, challenge).
const S = h([W, challenge], 3n);
await run('b3', { W, N1, C, challenge, S }, { W: Wwrong, N1, C, challenge, S });

// 18plus: leaf = PoseidonEx(3,1) initialState 6 over (C, birth year, code); inner nodes initialState 7.
const DEPTH = 8, current = 2026, limit = 19, code = veld('code');
const sibling = Array.from({ length: DEPTH }, (_, i) => veld('pad' + i));
const direction = [0, 1, 0, 1, 1, 0, 0, 1];
function root(birthYear) {
  let node = h([C, BigInt(birthYear), code], 6n);
  for (let i = 0; i < DEPTH; i++) node = direction[i] === 0 ? h([node, sibling[i]], 7n) : h([sibling[i], node], 7n);
  return node;
}
const input18 = (birthYear, w = W) => ({
  W: w, N1, geboortejaar: birthYear, code, pad: sibling, richting: direction,
  C, challenge, S, root_van_merkle: root(birthYear), huidig_jaar: current, drempel: limit,
});
await run('18plus', input18(2000), input18(2000, Wwrong), [
  ['age below the limit (18 with limit 19)', input18(current - 18)],
  ['leaf not in the tree', { ...input18(2000), root_van_merkle: root(1999) }],
]);

console.log(failures ? `${failures} expectation(s) failed` : 'all expectations hold');
process.exit(failures ? 1 : 0);
