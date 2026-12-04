// Kinlattice-1 test suite: run with `npm test`.
import * as C from './src/core.js';
import assert from 'node:assert/strict';
const te = new TextEncoder(), td = new TextDecoder();
const fast = { m: 8192, t: 1, p: 1 }; // cheap Argon2 parameters for quick tests
let ok = 0; const pass = (m) => { ok++; console.log('ok', ok, '-', m); };

// 1. Vault: round trip, wrong password, tampering, abusive parameters
const pay = C.packPayload({ kind: 'text', data: te.encode('Alarm PIN 4821 · cuenta ñ €') });
assert.equal(pay.length % 256, 0);
const box = await C.vaultEncrypt('horse-bulb-train-cloud-sea-sun', pay, null, fast);
const txt = C.armor(box);
assert.match(txt, /BEGIN KINLATTICE VAULT/);
const back = C.unpackPayload(await C.vaultDecrypt('horse-bulb-train-cloud-sea-sun', C.dearmor(txt)));
assert.equal(td.decode(back.data), 'Alarm PIN 4821 · cuenta ñ €'); pass('vault text round trip');
await assert.rejects(C.vaultDecrypt('other', box), /BAD_KEY/); pass('wrong password rejected');
const bad = box.slice(); bad[bad.length - 5] ^= 1;
await assert.rejects(C.vaultDecrypt('horse-bulb-train-cloud-sea-sun', bad), /BAD_KEY/); pass('tampered ciphertext detected');
const badH = box.slice(); badH[20] ^= 1;
await assert.rejects(C.vaultDecrypt('horse-bulb-train-cloud-sea-sun', badH), /BAD_KEY/); pass('tampered header detected');
const evil = box.slice(); evil[5] = 0x7f;
await assert.rejects(C.vaultDecrypt('x', evil), /FORMAT/); pass('abusive Argon2 parameters refused');
assert.throws(() => C.dearmor('hello'), /FORMAT/); pass('garbage input refused');

// 2. Binary file
const bin = new Uint8Array(100000).map((_, i) => (i * 7) & 255);
const fbox = await C.vaultEncrypt('k', C.packPayload({ kind: 'file', name: 'deeds.pdf', mime: 'application/pdf', data: bin }), null, fast);
const fb = C.unpackPayload(await C.vaultDecrypt('k', fbox));
assert.equal(fb.name, 'deeds.pdf'); assert.deepEqual(fb.data, bin); pass('vault file round trip');

// 3. Real parameters (64 MiB)
const t0 = Date.now(); let prog = 0;
const real = await C.vaultEncrypt('real', pay, (p) => { prog = p; });
assert.ok(C.unpackPayload(await C.vaultDecrypt('real', real)));
assert.equal(prog, 1); pass(`Argon2id 64 MiB with progress (${Date.now() - t0} ms for encrypt + decrypt)`);

// 4. Identities, 24 words, public keys
const seedA = C.newSeed(), wordsA = C.seedToWords(seedA, 'en');
assert.equal(wordsA.split(' ').length, 24);
assert.deepEqual(C.wordsToSeed(wordsA.toUpperCase() + '  '), seedA); pass('24 English words restore the seed');
assert.deepEqual(C.wordsToSeed(C.seedToWords(seedA, 'es')), seedA); pass('24 Spanish words restore the seed');
assert.throws(() => C.wordsToSeed(wordsA.split(' ').reverse().join(' ')), /BAD_WORDS/); pass('words in the wrong order refused');
const A = C.identityFromSeed(seedA, 'Ismael');
const A2 = C.identityFromSeed(C.wordsToSeed(wordsA), 'Ismael');
assert.deepEqual(A.kpk, A2.kpk); assert.deepEqual(A.dpk, A2.dpk); pass('identity is deterministic');
const B = C.identityFromSeed(C.newSeed(), 'Mamá');
const E = C.identityFromSeed(C.newSeed(), 'Scammer');
const Bp = C.parsePublic(C.dearmor(C.armor(C.publicCode(B))));
assert.equal(Bp.name, 'Mamá'); assert.deepEqual(Bp.fp, B.fp);
pass(`public key ${C.publicCode(B).length} bytes, fingerprint ${C.fpWords(B.fp, 'en').join(' ')} / ${C.fpCode(B.fp)}`);
const Ap = C.parsePublic(C.publicCode(A));

// 5. Family messages
const msgPay = C.packPayload({ data: te.encode('The new code word is: sunflower') });
const msg = C.familyEncrypt(A, Bp, msgPay);
let r = C.familyDecrypt(B, C.dearmor(C.armor(msg)), [Ap]);
assert.equal(td.decode(C.unpackPayload(r.payload).data), 'The new code word is: sunflower');
assert.equal(r.verified, true); assert.equal(r.sender.name, 'Ismael'); pass(`message decrypted, signature verified (${msg.length} bytes)`);
r = C.familyDecrypt(B, msg, []);
assert.equal(r.verified, false); assert.equal(r.sender, null); pass('unknown sender flagged as unverified');
assert.throws(() => C.familyDecrypt(E, msg, [Ap]), /NOT_FOR_ME/); pass('another recipient cannot open it');
const tm = msg.slice(); tm[tm.length - 40] ^= 1;
assert.throws(() => C.familyDecrypt(B, tm, [Ap]), /TAMPERED/); pass('tampered message detected');
const tk = msg.slice(); tk[100] ^= 1;
assert.throws(() => C.familyDecrypt(B, tk, [Ap]), /TAMPERED/); pass('altered ML-KEM capsule detected');
const forged = C.familyEncrypt({ ...E, fp: A.fp }, Bp, msgPay); // scammer claims to be Ismael
r = C.familyDecrypt(B, forged, [Ap]);
assert.equal(r.verified, false); pass('forged sender detected');
r = C.familyDecrypt(A, C.familyEncrypt(A, Ap, msgPay), []);
assert.equal(r.verified, true); pass('message to oneself');

// 6. Passwords
for (const lang of ['en', 'es']) {
  const pp = C.passphrase(7, '-', lang);
  assert.equal(pp.text.split('-').length, 7); assert.equal(pp.bits, 77);
  assert.equal(C.estimateBits(pp.text), 77); pass(`${lang} passphrase ${pp.text} -> ${C.crackTime(77, lang)}`);
}
const rp = C.randomPassword(20, { lower: 1, upper: 1, digits: 1, symbols: 1 });
assert.equal(rp.text.length, 20); assert.ok(rp.bits >= 120); pass(`random password ${rp.bits} bits`);
for (const w of ['123456', 'London2024!', 'Contraseña1234']) assert.ok(C.estimateBits(w) < 50, w);
pass('common passwords rated weak');

console.log(`\nAll ${ok} tests passed.`);
