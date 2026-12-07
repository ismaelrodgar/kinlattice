// Kinlattice-1 unit tests. `npm test` runs this file and tests/fuzz.mjs.
import * as C from '../src/core.js';
import assert from 'node:assert/strict';
const te = new TextEncoder(), td = new TextDecoder();
const fast = { m: 8192, t: 1, p: 1 }; // cheap Argon2 parameters for quick tests
let ok = 0; const pass = (m) => { ok++; console.log('ok', ok, '-', m); };
const flip = (b, i) => { const c = b.slice(); c[i] ^= 1; return c; };
const contains = (hay, needle) => { outer: for (let i = 0; i + needle.length <= hay.length; i++) { for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer; return true; } return false; };

// 1. Vault
const PW = 'horse-bulb-train-cloud-sea-sun';
const pay = C.packPayload({ kind: 'text', data: te.encode('Alarm PIN 4821 · cuenta ñ €') });
assert.equal(pay.length % 256, 0);
const box = await C.vaultEncrypt(PW, pay, null, fast);
assert.match(C.armor(box), /BEGIN KINLATTICE VAULT/);
assert.equal(td.decode(C.unpackPayload(await C.vaultDecrypt(PW, C.dearmor(C.armor(box)))).data), 'Alarm PIN 4821 · cuenta ñ €');
pass('vault text round trip');
await assert.rejects(C.vaultDecrypt('other', box), /BAD_KEY/); pass('wrong password rejected');
await assert.rejects(C.vaultDecrypt(PW, flip(box, box.length - 5)), /BAD_KEY/); pass('tampered ciphertext detected');
await assert.rejects(C.vaultDecrypt(PW, flip(box, 20)), /BAD_KEY/); pass('tampered salt detected');
await assert.rejects(C.vaultDecrypt(PW, flip(box, 40)), /BAD_KEY/); pass('tampered nonce detected');
await assert.rejects(C.vaultDecrypt(PW, flip(box, 2)), /FORMAT/); pass('tampered magic detected');
{ const e = box.slice(); e[5] = 0x7f; await assert.rejects(C.vaultDecrypt('x', e), /FORMAT/); }
{ const e = box.slice(); e.set([0, 4, 0, 1], 5); await assert.rejects(C.vaultDecrypt('x', e), /FORMAT/); } // 256 MiB + 1 KiB
{ const e = box.slice(); e[9] = 200; await assert.rejects(C.vaultDecrypt('x', e), /FORMAT/); }
{ const e = box.slice(); e[10] = 0; await assert.rejects(C.vaultDecrypt('x', e), /FORMAT/); }
pass('abusive Argon2 parameters refused (memory over 256 MiB, too many passes, zero lanes)');
{ const e = box.slice(); e[9] = 2; await assert.rejects(C.vaultDecrypt(PW, e), /BAD_KEY/); pass('lowering the Argon2 cost in the header breaks the block'); }
await assert.rejects(C.vaultDecrypt(PW, box.slice(0, box.length - 1)), /BAD_KEY|FORMAT/); pass('truncated block refused');
await assert.rejects(C.vaultEncrypt('', pay, null, fast), /BAD_KEY/); pass('empty password refused');
assert.throws(() => C.dearmor('hello'), /FORMAT/); assert.throws(() => C.dearmor('-----BEGIN KINLATTICE VAULT-----\n!!!\n-----END KINLATTICE VAULT-----'), /FORMAT/);
pass('garbage input refused');
{ // the generator's decomposed accents and a typed (composed) password must open the same vault
  const nfd = 'canción-niño-pájaro'.normalize('NFD'), nfc = nfd.normalize('NFC');
  const b = await C.vaultEncrypt(nfd, pay, null, fast);
  assert.ok(await C.vaultDecrypt(nfc, b)); pass('accented passwords open regardless of Unicode form');
}
{ const a = await C.vaultEncrypt(PW, pay, null, fast), b = await C.vaultEncrypt(PW, pay, null, fast);
  assert.notDeepEqual(a.slice(11, 63), b.slice(11, 63)); assert.notDeepEqual(a.slice(63), b.slice(63)); pass('same content and password give different salts, nonces and ciphertext'); }

// 2. Files and payloads
const bin = new Uint8Array(100000).map((_, i) => (i * 7) & 255);
const fbox = await C.vaultEncrypt('k', C.packPayload({ kind: 'file', name: 'escrituras-ñ.pdf', mime: 'application/pdf', data: bin }), null, fast);
const fb = C.unpackPayload(await C.vaultDecrypt('k', fbox));
assert.equal(fb.name, 'escrituras-ñ.pdf'); assert.equal(fb.mime, 'application/pdf'); assert.deepEqual(fb.data, bin); pass('vault file round trip');
{ const long = 'ñ'.repeat(400) + '.pdf'; const p = C.unpackPayload(C.packPayload({ kind: 'file', name: long, data: bin }));
  assert.ok(p.name.length > 200 && /^ñ+$/.test(p.name)); pass('very long names are cut without breaking UTF-8'); }
{ const p = C.packPayload({ data: te.encode('x') }); p[p.length - 1] = 1; assert.throws(() => C.unpackPayload(p), /FORMAT/); pass('non-zero padding refused'); }
for (const size of [0, 1, 255, 256, 257, 4096]) {
  const d = new Uint8Array(size).map(() => Math.random() * 256);
  assert.deepEqual(C.unpackPayload(await C.vaultDecrypt('k', await C.vaultEncrypt('k', C.packPayload({ data: d }), null, fast))).data, d);
}
pass('payload sizes 0, 1, 255, 256, 257, 4096 round trip');

// 3. Real parameters (64 MiB)
const t0 = Date.now(); let prog = 0;
const real = await C.vaultEncrypt('real', pay, (p) => { prog = p; });
assert.equal(real[5] * 2 ** 24 + real[6] * 2 ** 16 + real[7] * 256 + real[8], 65536); assert.equal(real[9], 3);
assert.ok(C.unpackPayload(await C.vaultDecrypt('real', real)));
assert.equal(prog, 1); pass(`Argon2id 64 MiB, 3 passes, with progress (${Date.now() - t0} ms for encrypt + decrypt)`);

// 4. Identities and public keys
const seedA = C.newSeed(), wordsA = C.seedToWords(seedA, 'en');
assert.equal(wordsA.split(' ').length, 24);
assert.deepEqual(C.wordsToSeed(wordsA.toUpperCase() + '  '), seedA); pass('24 English words restore the seed');
assert.deepEqual(C.wordsToSeed(C.seedToWords(seedA, 'es')), seedA); pass('24 Spanish words restore the seed');
{ const es = C.seedToWords(seedA, 'es').normalize('NFKD').replace(/\p{M}/gu, '');
  assert.deepEqual(C.wordsToSeed(es.toUpperCase()), seedA); pass('Spanish words typed without accents or in capitals restore the seed');
  assert.deepEqual(C.wordsToSeed(wordsA.split(' ').map((w) => w.slice(0, 4)).join('  ')), seedA); pass('the first 4 letters of each word are enough');
  assert.throws(() => C.wordsToSeed(wordsA.split(' ').slice(0, 23).join(' ')), /BAD_WORDS/); pass('23 words refused'); }
assert.throws(() => C.wordsToSeed(wordsA.split(' ').reverse().join(' ')), /BAD_WORDS/); pass('words in the wrong order refused');
const A = C.identityFromSeed(seedA, 'Ismael');
const A2 = C.identityFromSeed(C.wordsToSeed(wordsA), 'Ismael');
assert.deepEqual(A.kpk, A2.kpk); assert.deepEqual(A.dpk, A2.dpk); assert.deepEqual(A.xpk, A2.xpk); assert.deepEqual(A.spk, A2.spk); pass('identity (X25519, ML-KEM, ML-DSA and SLH-DSA keys) is deterministic');
const B = C.identityFromSeed(C.newSeed(), 'Mamá');
const E = C.identityFromSeed(C.newSeed(), 'Scammer');
const pubB = C.publicCode(B);
const Bp = C.parsePublic(C.dearmor(C.armor(pubB)));
assert.equal(Bp.name, 'Mamá'); assert.deepEqual(Bp.fp, B.fp);
pass(`public key ${pubB.length} bytes, fingerprint ${C.fpWords(B.fp, 'en').join(' ')} / ${C.fpCode(B.fp)}`);
const Ap = C.parsePublic(C.publicCode(A));
const nameLen = te.encode('Mamá').length;
{ const off = 6 + nameLen + 32; const bad = pubB.slice(); bad[off] = 0xff; bad[off + 1] |= 0x0f; // coefficient 4095 >= q
  assert.throws(() => C.parsePublic(bad), /FORMAT/); pass('ML-KEM public key with an out-of-range coefficient refused'); }
{ const bad = pubB.slice(); const xo = 6 + nameLen; bad.fill(0, xo, xo + 32);
  assert.throws(() => C.parsePublic(bad), /FORMAT/); bad[xo] = 1; // X25519 point of small order
  assert.throws(() => C.parsePublic(bad), /FORMAT/); pass('X25519 zero and small-order points refused'); }
assert.throws(() => C.parsePublic(pubB.slice(0, pubB.length - 1)), /FORMAT/); pass('truncated public key refused');
{ const bad = pubB.slice(); bad[6] = 0xff; assert.throws(() => C.parsePublic(bad), /FORMAT/); pass('invalid UTF-8 name refused'); }
assert.equal(C.parsePublic(C.publicCode({ ...A, name: 'x'.repeat(500) })).name.length, 120); pass('long names fit the 120-byte limit');
assert.throws(() => C.dearmor(C.armor(pubB).replace('PUBLIC KEY', 'VAULT')), /FORMAT/); pass('armor label must match the content type');

// 5. Family messages
const msgPay = C.packPayload({ data: te.encode('The new code word is: sunflower') });
const sent = Date.now();
const msg = C.familyEncrypt(A, Bp, msgPay, sent);
let r = C.familyDecrypt(B, C.dearmor(C.armor(msg)), [Ap]);
assert.equal(td.decode(C.unpackPayload(r.payload).data), 'The new code word is: sunflower');
assert.equal(r.verified, true); assert.equal(r.sender.name, 'Ismael'); assert.equal(r.sentAt, sent);
pass(`message decrypted, signature and signed date verified (${msg.length} bytes)`);
assert.ok(!contains(msg, B.fp) && !contains(msg, A.fp)); pass('neither recipient nor sender fingerprint appears in the clear');
r = C.familyDecrypt(B, msg, []);
assert.equal(r.verified, false); assert.equal(r.sender, null); pass('unknown sender flagged as unverified');
assert.throws(() => C.familyDecrypt(E, msg, [Ap]), /CANNOT_OPEN/); pass('another recipient cannot open it');
assert.throws(() => C.familyDecrypt(B, flip(msg, msg.length - 40), [Ap]), /CANNOT_OPEN/); pass('tampered body detected');
assert.throws(() => C.familyDecrypt(B, flip(msg, 100), [Ap]), /CANNOT_OPEN/); pass('altered ML-KEM capsule detected');
assert.throws(() => C.familyDecrypt(B, flip(msg, 10), [Ap]), /CANNOT_OPEN/); pass('altered X25519 ephemeral key detected');
assert.throws(() => C.familyDecrypt(B, flip(msg, 1620), [Ap]), /CANNOT_OPEN/); pass('altered nonce detected');
assert.throws(() => C.familyDecrypt(B, msg.slice(0, msg.length - 1), [Ap]), /CANNOT_OPEN|FORMAT/); pass('truncated message refused');
{ const bad = msg.slice(); bad.fill(0, 5, 37); assert.throws(() => C.familyDecrypt(B, bad, [Ap]), /CANNOT_OPEN/); pass('zero ephemeral key refused'); }
r = C.familyDecrypt(B, C.familyEncrypt({ ...E, fp: A.fp }, Bp, msgPay), [Ap]);
assert.equal(r.verified, false); assert.equal(r.sender, null); pass('forged sender (scammer using a relative’s fingerprint) detected');
r = C.familyDecrypt(B, C.familyEncrypt({ ...A, ssk: E.ssk }, Bp, msgPay), [Ap]);
assert.equal(r.verified, false); pass('valid ML-DSA signature but forged SLH-DSA signature: rejected');
r = C.familyDecrypt(B, C.familyEncrypt({ ...A, dsk: E.dsk }, Bp, msgPay), [Ap]);
assert.equal(r.verified, false); pass('valid SLH-DSA signature but forged ML-DSA signature: rejected');
{ const fakeKey = C.parsePublic(C.publicCode({ ...A, spk: E.spk })); assert.notEqual(C.fpHex(fakeKey.fp), C.fpHex(Ap.fp)); pass('swapping one public key changes the fingerprint'); }
r = C.familyDecrypt(B, C.familyEncrypt(A, Bp, msgPay, Date.UTC(2020, 0, 1)), [Ap]);
assert.equal(r.verified, true); assert.equal(r.sentAt, Date.UTC(2020, 0, 1)); pass('old signed date is reported so replays can be flagged');
r = C.familyDecrypt(A, C.familyEncrypt(A, Ap, msgPay), []);
assert.equal(r.verified, true); pass('message to oneself');
{ const m1 = C.familyEncrypt(A, Bp, msgPay, sent), m2 = C.familyEncrypt(A, Bp, msgPay, sent);
  assert.notDeepEqual(m1.slice(5, 1641), m2.slice(5, 1641)); pass('each message uses fresh ephemeral keys, capsule and nonces'); }
{ const big = new Uint8Array(3_000_000).map((_, i) => i & 255);
  const m2 = C.familyEncrypt(A, Bp, C.packPayload({ kind: 'file', name: 'foto.jpg', data: big }));
  assert.deepEqual(C.unpackPayload(C.familyDecrypt(B, m2, [Ap]).payload).data, big); pass('3 MB file in a family message'); }
assert.throws(() => C.familyEncrypt(A, { ...Bp, xpk: new Uint8Array(32) }, msgPay), /FORMAT/); pass('sending to a zero X25519 key refused');

// 6. Contact list integrity
const list = [{ pub: 'AAA', v: true }, { pub: 'BBB', v: false }];
const mac = C.contactsMac(A, list);
assert.equal(C.contactsMac(A2, list), mac);
assert.notEqual(C.contactsMac(A, [{ pub: 'AAA', v: true }, { pub: 'BBB', v: true }]), mac);
assert.notEqual(C.contactsMac(B, list), mac); pass('contact list MAC detects outside changes');
C.lockIdentity(A2); assert.ok([A2.dsk, A2.ksk, A2.xsk, A2.ssk, A2.mk].every((k) => k.every((x) => x === 0))); pass('locking wipes all secret keys from memory');

// 7. Self-test
assert.equal(await C.selfTest({ fp: 'a8eae612af8e7a33ecf6216bd1d68e23' }), true);
assert.equal(await C.selfTest({ fp: '00' }), false); pass('self-test passes with the known answer and fails otherwise');

// 8. Passwords
for (const lang of ['en', 'es']) {
  const pp = C.passphrase(7, '-', lang);
  assert.equal(pp.text.split('-').length, 7); assert.equal(pp.bits, 77);
  let min = Infinity; for (let i = 0; i < 2000; i++) min = Math.min(min, C.estimateBits(C.passphrase(7, '-', lang).text));
  assert.ok(min >= 60, 'generated passphrase scored ' + min);
  pass(`${lang} passphrases always pass the minimum (lowest of 2,000: ${min} bits); e.g. ${pp.text} -> ${C.crackTime(77, lang)}`);
}
const rp = C.randomPassword(20, { lower: 1, upper: 1, digits: 1, symbols: 1 });
assert.equal(rp.text.length, 20); assert.ok(rp.bits >= 120); assert.ok(C.estimateBits(rp.text) >= 90); pass(`random password ${rp.bits} bits`);
for (const w of ['123456', 'password', 'qwerty123', 'London2024!', 'Sevilla2024!', 'P@ssw0rd2024', 'Contraseña1234', 'aaaaaaaaaaaaaaaaaaaaaaaa', 'abcabcabcabcabcabc', 'qwertyuiop1234567890', 'betisbetisbetisbetis', 'teamo123456', 'Iloveyou2025']) {
  assert.ok(C.estimateBits(w) < 60, w + ' scored ' + C.estimateBits(w));
}
pass('common, repeated, keyboard and leetspeak passwords stay below the 60-bit minimum');
{ const counts = {}; for (let i = 0; i < 40000; i++) { const d = C.randomPassword(1, { digits: 1 }).text; counts[d] = (counts[d] || 0) + 1; }
  const v = Object.values(counts); assert.equal(v.length, 8); assert.ok(Math.max(...v) / Math.min(...v) < 1.12); pass('random generator is unbiased (8 digits, 40,000 draws)'); }

console.log(`\nAll ${ok} unit tests passed.`);
