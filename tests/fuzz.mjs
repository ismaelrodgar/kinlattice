// Fuzzing: thousands of corrupted, truncated and random inputs. Every one must either be refused with a known
// error code or (for public keys) parse into a different identity. Nothing may ever decrypt to the wrong content
// or report a forged message as verified. Deterministic seed, so CI runs are reproducible.
import * as C from '../src/core.js';
import assert from 'node:assert/strict';

let seed = Number(process.env.FUZZ_SEED || 0x4b4c5431) >>> 0;
const rnd = () => { seed ^= seed << 13; seed >>>= 0; seed ^= seed >>> 17; seed ^= seed << 5; seed >>>= 0; return seed / 2 ** 32; };
const ri = (n) => Math.floor(rnd() * n);
const KNOWN = /^(FORMAT|BAD_KEY|CANNOT_OPEN|BAD_WORDS)$/;
const te = new TextEncoder();
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
function mutate(src) {
  const b = src.slice();
  switch (ri(5)) {
    case 0: { const i = ri(b.length); b[i] ^= 1 + ri(255); return b; } // change one byte
    case 1: { for (let k = 0; k < 1 + ri(8); k++) b[ri(b.length)] ^= 1 + ri(255); return b; } // change a few bytes
    case 2: return b.slice(0, ri(b.length)); // truncate
    case 3: { const x = new Uint8Array(b.length + 1 + ri(300)); x.set(b); for (let i = b.length; i < x.length; i++) x[i] = ri(256); return x; } // extend
    default: { const i = ri(b.length - 32); b.set(Array.from({ length: 32 }, () => ri(256)), i); return b; } // overwrite 32 bytes
  }
}
const counts = {};
const note = (e) => { assert.match(e.message, KNOWN, 'unexpected error: ' + e.stack); counts[e.message] = (counts[e.message] || 0) + 1; };
const expectRefused = (fn) => { try { fn(); return false; } catch (e) { note(e); return true; } };
const expectRefusedAsync = async (fn) => { try { await fn(); return false; } catch (e) { note(e); return true; } };
const t0 = Date.now();
console.log(`Fuzzing with seed ${seed} (set FUZZ_SEED=${seed} to repeat this run)`);

// 1. Vault blocks
const fast = { m: 8192, t: 1, p: 1 };
const pay = C.packPayload({ data: te.encode('secret: 4821') });
const box = await C.vaultEncrypt('pw', pay, null, fast);
const N_VAULT = Number(process.env.FUZZ_VAULT || 300);
for (let i = 0; i < N_VAULT; i++) {
  const m = mutate(box);
  if (eq(m, box)) continue;
  assert.ok(await expectRefusedAsync(() => C.vaultDecrypt('pw', m)), 'a corrupted vault block opened');
}
console.log(`ok - ${N_VAULT} corrupted vault blocks all refused`);

// 2. Family messages
const A = C.identityFromSeed(C.newSeed(), 'A'), B = C.identityFromSeed(C.newSeed(), 'B');
const Ap = C.parsePublic(C.publicCode(A)), Bp = C.parsePublic(C.publicCode(B));
const msg = C.familyEncrypt(A, Bp, pay);
const N_MSG = Number(process.env.FUZZ_MSG || 3000);
for (let i = 0; i < N_MSG; i++) {
  const m = mutate(msg);
  if (eq(m, msg)) continue;
  assert.ok(expectRefused(() => C.familyDecrypt(B, m, [Ap])), 'a corrupted message opened');
}
console.log(`ok - ${N_MSG} corrupted family messages all refused`);

// 3. Public keys: refused, or a different identity (different fingerprint), never the same fingerprint with other keys
const pub = C.publicCode(A);
const N_PUB = Number(process.env.FUZZ_PUB || 3000);
let otherId = 0;
for (let i = 0; i < N_PUB; i++) {
  const m = mutate(pub);
  if (eq(m, pub)) continue;
  try {
    const k = C.parsePublic(m);
    const sameKeys = eq(k.xpk, Ap.xpk) && eq(k.kpk, Ap.kpk) && eq(k.dpk, Ap.dpk);
    assert.ok(sameKeys || C.fpHex(k.fp) !== C.fpHex(Ap.fp), 'altered keys kept the same fingerprint');
    if (!sameKeys) otherId++;
  } catch (e) { note(e); }
}
console.log(`ok - ${N_PUB} corrupted public keys: refused or a different fingerprint (${otherId} parsed as other identities)`);

// 4. Random garbage into every parser
const N_RAND = Number(process.env.FUZZ_RAND || 3000);
for (let i = 0; i < N_RAND; i++) {
  const len = ri(12000), g = new Uint8Array(len).map(() => ri(256));
  if (len >= 5 && ri(2)) g.set([0x4b, 0x4c, 0x54, 0x31, 1 + ri(3)]); // valid magic and type, random rest
  expectRefused(() => C.familyDecrypt(B, g, [Ap]));
  try { C.parsePublic(g); } catch (e) { note(e); }
  try { C.unpackPayload(g); } catch (e) { note(e); }
  try { C.dearmor(C.b64(g)); } catch (e) { note(e); }
  try { C.dearmor(String.fromCharCode(...g.slice(0, 2000))); } catch (e) { note(e); }
  try { C.wordsToSeed(Array.from({ length: 24 }, () => C.WORDS.en[ri(2048)]).join(' ')); } catch (e) { note(e); }
}
console.log(`ok - ${N_RAND} random inputs into every parser: only known errors`);

// 5. The originals still work after all that
assert.equal(C.familyDecrypt(B, msg, [Ap]).verified, true);
assert.ok(await C.vaultDecrypt('pw', box));
console.log(`ok - originals still open\n\nFuzzing passed in ${((Date.now() - t0) / 1000).toFixed(1)} s. Refusals by code: ${JSON.stringify(counts)}`);
