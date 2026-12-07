// Cross-validation against independent Python implementations (tests/crossvalidate.py).
//   node tests/interop.mjs make  <out.json>   write vectors made by this JavaScript code
//   node tests/interop.mjs check <py.json>    open the vault and message the Python code made, verify the signature
import * as C from '../src/core.js';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
const hex = (b) => Buffer.from(b).toString('hex'), unhex = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const [mode, file] = process.argv.slice(2);
const fast = { m: 8192, t: 2, p: 1 };

if (mode === 'make') {
  const seedA = C.newSeed(), seedB = C.newSeed();
  const A = C.identityFromSeed(seedA, 'Ana'), B = C.identityFromSeed(seedB, 'Benito');
  const Bp = C.parsePublic(C.publicCode(B));
  const payload = C.packPayload({ kind: 'file', name: 'nómina-ñ.pdf', mime: 'application/pdf', data: new Uint8Array(3000).map((_, i) => (i * 31) & 255) });
  const sentAt = Date.UTC(2026, 11, 4, 8, 30);
  const out = {
    seedA: hex(seedA), seedB: hex(seedB),
    A: { xpk: hex(A.xpk), kpk: hex(A.kpk), dpk: hex(A.dpk), spk: hex(A.spk), fp: hex(A.fp) },
    B: { xpk: hex(B.xpk), kpk: hex(B.kpk), dpk: hex(B.dpk), spk: hex(B.spk), fp: hex(B.fp) },
    vault: { password: 'Pájaro-niño-cañón-7', params: fast, block: hex(await C.vaultEncrypt('Pájaro-niño-cañón-7', payload, null, fast)) },
    message: { block: hex(C.familyEncrypt(A, Bp, payload, sentAt)), sentAt },
    payload: hex(payload),
  };
  writeFileSync(file, JSON.stringify(out));
  console.log('JavaScript vectors written to', file);
} else if (mode === 'check') {
  const v = JSON.parse(readFileSync(file, 'utf8'));
  const A = C.identityFromSeed(unhex(v.seedA), 'Ana'), B = C.identityFromSeed(unhex(v.seedB), 'Benito');
  const Ap = C.parsePublic(C.publicCode(A));
  const pv = await C.vaultDecrypt(v.vault.password, unhex(v.vault.block));
  assert.deepEqual(C.unpackPayload(pv), C.unpackPayload(unhex(v.payload)));
  console.log('ok - JavaScript opens the vault block made by Python (argon2-cffi, cryptography, pycryptodome)');
  const r = C.familyDecrypt(B, unhex(v.message.block), [Ap]);
  assert.equal(r.verified, true); assert.equal(r.sentAt, v.message.sentAt);
  assert.deepEqual(r.payload, unhex(v.payload));
  console.log('ok - JavaScript opens the family message made by Python (kyber-py, dilithium-py, slh-dsa) and verifies both signatures');
} else { console.error('usage: interop.mjs make|check <file>'); process.exit(2); }
