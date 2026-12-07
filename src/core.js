// Kinlattice-1: standard building blocks stacked in layers. Nothing home-made.
//
// Vault (password):  Argon2id (64 MiB, 3 passes) -> HKDF-SHA-512 -> XChaCha20-Poly1305 inside AES-256-GCM
// Family message:    ML-KEM-1024 + X25519 hybrid -> HKDF-SHA-512 -> the same two layers,
//                    plus an ML-DSA-87 signature over a timestamp and the payload, bound to both parties.
//                    The recipient is not named in clear: only their key can tell the message is theirs.
// Identity:          32 random bytes = 24 BIP-39 words; every key is derived from them.
// See PROTOCOL.md for the byte layout.
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_192f as slh } from '@noble/post-quantum/slh-dsa.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { gcm } from '@noble/ciphers/aes.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { entropyToMnemonic, mnemonicToEntropy, validateMnemonic } from '@scure/bip39';
import { wordlist as EN } from '@scure/bip39/wordlists/english.js';
import { wordlist as ES } from '@scure/bip39/wordlists/spanish.js';
import { COMMON, WEAK_WORDS } from './data/common-passwords.js';
import { SELFTEST_MSG, SELFTEST_AT } from './data/selftest-kat.js';

export const WORDS = { en: EN, es: ES };
const MAGIC = [0x4b, 0x4c, 0x54, 0x31]; // "KLT1"
const isKind = (bytes, type) => !!bytes && bytes.length >= 6 && MAGIC.every((v, i) => bytes[i] === v) && bytes[4] === type;
const T_VAULT = 1, T_MSG = 2, T_PUB = 3;
export const TYPES = { VAULT: T_VAULT, MSG: T_MSG, PUB: T_PUB };
const te = new TextEncoder(), td = new TextDecoder('utf-8', { fatal: true });
const u8 = (s) => te.encode(s);
const L = (s) => u8('KINLATTICE-1/' + s); // domain separation labels
export const ARGON = { m: 65536, t: 3, p: 1 }; // 64 MiB, 3 passes (RFC 9106 second recommended option, single lane)
const LIMITS = { mMin: 8192, mMax: 262144, tMax: 8, pMax: 4 }; // what a reader accepts: 8–256 MiB
const SIG_LEN = 3309 + 1318; // ML-DSA-87 signature: 4627 bytes
const SLH_LEN = 35664; // SLH-DSA-SHA2-192f signature (FIPS 205, hash-based, security category 3)
const SLH_PK = 48;
const MAX_NAME = 120; // bytes
const wl = (lang) => WORDS[lang] || EN;

export function concat(...arrs) {
  let n = 0; for (const a of arrs) n += a.length;
  const out = new Uint8Array(n); let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
}
const u16 = (n) => new Uint8Array([(n >>> 8) & 255, n & 255]);
const u32 = (n) => new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const u64 = (n) => concat(u32(Math.floor(n / 0x100000000)), u32(n >>> 0));
const r16 = (b, o) => (b[o] << 8) | b[o + 1];
const r32 = (b, o) => ((b[o] << 24) >>> 0) + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3];
const r64 = (b, o) => r32(b, o) * 0x100000000 + r32(b, o + 4);
export function wipe(...arrs) { for (const a of arrs) if (a && a.fill) a.fill(0); }
function eq(a, b) { if (!a || !b || a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; }
const allZero = (a) => a.every((x) => x === 0);
const fail = (code) => { throw new Error(code); };

// ---------- Base64 and text armor ----------
export function b64(bytes) {
  let s = ''; for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
export function unb64(str) {
  const clean = String(str).replace(/[^A-Za-z0-9+/=]/g, '');
  let s; try { s = atob(clean); } catch { fail('FORMAT'); }
  const out = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i); return out;
}
const LABEL = { [T_VAULT]: 'VAULT', [T_MSG]: 'FAMILY MESSAGE', [T_PUB]: 'PUBLIC KEY' };
export function armor(bytes) {
  const label = LABEL[bytes[4]] || 'DATA';
  const body = b64(bytes).match(/.{1,64}/g).join('\n');
  return `-----BEGIN KINLATTICE ${label}-----\n${body}\n-----END KINLATTICE ${label}-----`;
}
export function dearmor(text) {
  const t = String(text || '');
  const m = t.match(/-----BEGIN KINLATTICE ([A-Z ]+)-----([\s\S]*?)-----END KINLATTICE ([A-Z ]+)-----/);
  if (!m && /-----BEGIN /.test(t)) fail('FORMAT');
  const bytes = unb64(m ? m[2] : t);
  if (bytes.length < 6 || !MAGIC.every((v, i) => bytes[i] === v) || !LABEL[bytes[4]]) fail('FORMAT');
  if (m && (m[1] !== LABEL[bytes[4]] || m[3] !== m[1])) fail('FORMAT'); // the label must match the content
  return bytes;
}
export const kindOf = (bytes) => bytes[4];

// ---------- Content (text or file), padded so the size leaks less ----------
// Cut a string to at most `max` UTF-8 bytes without splitting a character.
function fitUtf8(str, max) { let s = Array.from(String(str)); let b = u8(s.join('')); while (b.length > max) { s = s.slice(0, -1); b = u8(s.join('')); } return b; }
export function packPayload({ kind = 'text', name = '', mime = '', data }) {
  const n = fitUtf8(name, 500), m = fitUtf8(mime, 255);
  const head = concat([1, kind === 'file' ? 2 : 1], u16(n.length), n, [m.length], m, u32(data.length));
  const raw = concat(head, data);
  const padded = new Uint8Array(Math.ceil((raw.length + 1) / 256) * 256);
  padded.set(raw); return padded;
}
export function unpackPayload(p) {
  try {
    if (!p || p.length < 9 || p[0] !== 1 || (p[1] !== 1 && p[1] !== 2)) fail('FORMAT');
    let o = 2; const nl = r16(p, o); o += 2;
    if (o + nl + 1 > p.length) fail('FORMAT');
    const name = td.decode(p.subarray(o, o + nl)); o += nl;
    const ml = p[o]; o += 1;
    if (o + ml + 4 > p.length) fail('FORMAT');
    const mime = td.decode(p.subarray(o, o + ml)); o += ml;
    const len = r32(p, o); o += 4;
    if (o + len > p.length) fail('FORMAT');
    for (let i = o + len; i < p.length; i++) if (p[i] !== 0) fail('FORMAT'); // padding must be zeros
    return { kind: p[1] === 2 ? 'file' : 'text', name, mime, data: p.slice(o, o + len) };
  } catch { fail('FORMAT'); }
}

// ---------- Two symmetric layers with independent keys ----------
// The header always ends with a 24-byte XChaCha nonce and a 12-byte GCM nonce; it is the AAD of both layers.
function seal(keys, header, plain) {
  const nx = header.subarray(header.length - 36, header.length - 12);
  const ng = header.subarray(header.length - 12);
  const inner = xchacha20poly1305(keys.subarray(0, 32), nx, header).encrypt(plain);
  try { return gcm(keys.subarray(32, 64), ng, header).encrypt(inner); } finally { wipe(inner); }
}
function open(keys, header, body) {
  const nx = header.subarray(header.length - 36, header.length - 12);
  const ng = header.subarray(header.length - 12);
  const inner = gcm(keys.subarray(32, 64), ng, header).decrypt(body);
  try { return xchacha20poly1305(keys.subarray(0, 32), nx, header).decrypt(inner); } finally { wipe(inner); }
}

// ---------- Password vault ----------
// Header (63 bytes): magic(4) type(1) m_KiB(4) t(1) p(1) salt(16) nonceX(24) nonceG(12)
const H_VAULT = 63;
async function passKeys(password, header, salt, m, t, p, onProgress) {
  const pw = u8(String(password).normalize('NFC'));
  const opts = { m, t, p, dkLen: 32, asyncTick: 20 };
  if (typeof onProgress === 'function') opts.onProgress = onProgress;
  const ikm = await argon2idAsync(pw, salt, opts);
  const keys = hkdf(sha512, ikm, undefined, concat(L('vault'), header), 64);
  wipe(pw, ikm); return keys;
}
export async function vaultEncrypt(password, payload, onProgress, params = ARGON) {
  if (!password) fail('BAD_KEY');
  const salt = randomBytes(16), nx = randomBytes(24), ng = randomBytes(12);
  const header = concat(MAGIC, [T_VAULT], u32(params.m), [params.t, params.p], salt, nx, ng);
  const keys = await passKeys(password, header, salt, params.m, params.t, params.p, onProgress);
  try { return concat(header, seal(keys, header, payload)); } finally { wipe(keys); }
}
export async function vaultDecrypt(password, bytes, onProgress) {
  if (!isKind(bytes, T_VAULT) || bytes.length < H_VAULT + 32 + 256) fail('FORMAT');
  const header = bytes.slice(0, H_VAULT);
  const m = r32(header, 5), t = header[9], p = header[10];
  // refuse cost parameters a crafted block could use to freeze the device
  if (m < LIMITS.mMin || m > LIMITS.mMax || t < 1 || t > LIMITS.tMax || p < 1 || p > LIMITS.pMax || m < 8 * p) fail('FORMAT');
  const keys = await passKeys(password, header, header.subarray(11, 27), m, t, p, onProgress);
  try { return open(keys, header, bytes.subarray(H_VAULT)); }
  catch { fail('BAD_KEY'); }
  finally { wipe(keys); }
}

// ---------- Family identity (32 bytes = 24 words) ----------
export function newSeed() { return randomBytes(32); }
export const seedToWords = (seed, lang = 'en') => entropyToMnemonic(seed, wl(lang));
// Accents and capitals do not matter, and the first 4 letters of a word are enough (BIP-39 lists are built for this).
const plain = (w) => w.normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase();
let WIDX = null;
export function wordsToSeed(words) {
  if (!WIDX) WIDX = [EN, ES].map((list) => { const m = new Map(list.map((w) => [plain(w), w])); return { list, m, keys: [...m.keys()] }; });
  const typed = String(words).trim().split(/\s+/).map(plain);
  if (typed.length !== 24) fail('BAD_WORDS');
  for (const { list, m, keys } of WIDX) {
    const out = typed.map((t) => {
      if (m.has(t)) return m.get(t);
      const hits = t.length >= 4 ? keys.filter((k) => k.startsWith(t)) : [];
      return hits.length === 1 ? m.get(hits[0]) : null;
    });
    if (out.every(Boolean)) { const w = out.join(' '); if (validateMnemonic(w, list)) return mnemonicToEntropy(w, list); }
  }
  fail('BAD_WORDS');
}
export function identityFromSeed(seed, name) {
  if (!seed || seed.length !== 32) fail('BAD_WORDS');
  const d = (info, n) => hkdf(sha512, seed, u8('KINLATTICE-1'), u8(info), n);
  const xsk = d('x25519', 32), kseed = d('ml-kem-1024', 64), dseed = d('ml-dsa-87', 32), sseed = d('slh-dsa-sha2-192f', 72), mk = d('contacts-mac', 32);
  const kem = ml_kem1024.keygen(kseed), dsa = ml_dsa87.keygen(dseed), hs = slh.keygen(sseed);
  wipe(kseed, dseed, sseed);
  const id = { name: String(name), xsk, xpk: x25519.getPublicKey(xsk), ksk: kem.secretKey, kpk: kem.publicKey, dsk: dsa.secretKey, dpk: dsa.publicKey, ssk: hs.secretKey, spk: hs.publicKey, mk };
  id.fp = fingerprint(id); return id;
}
export function lockIdentity(id) { if (id) wipe(id.xsk, id.ksk, id.dsk, id.ssk, id.mk); }
export function fingerprint(k) { return sha256(concat(L('fingerprint'), k.xpk, k.kpk, k.dpk, k.spk)).slice(0, 16); }
export function fpWords(fp, lang = 'en') {
  const list = wl(lang);
  let bits = ''; for (const b of fp) bits += b.toString(2).padStart(8, '0');
  const out = []; for (let i = 0; i < 6; i++) out.push(list[parseInt(bits.slice(i * 11, i * 11 + 11), 2)]);
  return out;
}
export const fpHex = (fp) => Array.from(fp, (b) => b.toString(16).padStart(2, '0')).join('');
export const fpCode = (fp) => fpHex(fp).slice(0, 16).toUpperCase().match(/.{4}/g).join('-');
// The contact list is stored in the browser; this MAC (keyed by the identity) detects outside tampering.
export function contactsMac(id, contacts) { return fpHex(hmac(sha256, id.mk, u8(JSON.stringify(contacts)))); }

// Public key: magic(4) type(1) nameLen(1) name x25519(32) ml-kem-1024(1568) ml-dsa-87(2592) slh-dsa-sha2-192f(48)
export function publicCode(id) {
  const n = fitUtf8(id.name, MAX_NAME);
  return concat(MAGIC, [T_PUB], [n.length], n, id.xpk, id.kpk, id.dpk, id.spk);
}
// FIPS 203 encapsulation-key check: every 12-bit coefficient must be below q = 3329.
function mlkemKeyOk(pk) {
  for (let i = 0; i < 1536; i += 3) {
    const a = pk[i] | ((pk[i + 1] & 0x0f) << 8), b = (pk[i + 1] >> 4) | (pk[i + 2] << 4);
    if (a >= 3329 || b >= 3329) return false;
  }
  return true;
}
export function parsePublic(bytes) {
  if (!isKind(bytes, T_PUB)) fail('FORMAT');
  const nl = bytes[5]; let o = 6;
  if (nl > MAX_NAME || bytes.length !== o + nl + 32 + 1568 + 2592 + SLH_PK) fail('FORMAT');
  let name; try { name = td.decode(bytes.subarray(o, o + nl)); } catch { fail('FORMAT'); }
  o += nl;
  const k = { name, xpk: bytes.slice(o, o + 32), kpk: bytes.slice(o + 32, o + 1600), dpk: bytes.slice(o + 1600, o + 4192), spk: bytes.slice(o + 4192) };
  if (!mlkemKeyOk(k.kpk) || allZero(k.xpk)) fail('FORMAT');
  try { x25519.getSharedSecret(x25519.utils.randomSecretKey(), k.xpk); } catch { fail('FORMAT'); } // rejects small-order points
  k.fp = fingerprint(k); return k;
}

// ---------- Family message: post-quantum hybrid encryption + two independent signatures ----------
// Header (1641 bytes): magic(4) type(1) ephemeralX25519(32) mlkemCiphertext(1568) nonceX(24) nonceG(12)
// Encrypted body: senderFp(16) sentAtMs(8) sigLen(2) mlDsa87Sig(4627) slhDsaSig(35664) payload
// A message counts as signed only if BOTH signatures verify: forging one needs a break of module lattices
// (ML-DSA) AND of SHA-2 (SLH-DSA), two unrelated mathematical assumptions.
const H_MSG = 4 + 1 + 32 + 1568 + 24 + 12;
const BODY_MIN = 16 + 8 + 2 + SIG_LEN + SLH_LEN + 256;
function hybridKeys(ssK, ssX, header, recipientFp) {
  const keys = hkdf(sha512, concat(ssK, ssX), L('hybrid'), concat(header, recipientFp), 64);
  wipe(ssK, ssX); return keys;
}
const sigMsg = (rfp, sfp, ts, payload) => concat(L('signature'), rfp, sfp, ts, payload);
export function familyEncrypt(sender, recipient, payload, now = Date.now()) {
  const esk = randomBytes(32), epk = x25519.getPublicKey(esk);
  let ssX;
  try { ssX = x25519.getSharedSecret(esk, recipient.xpk); } catch { fail('FORMAT'); } finally { wipe(esk); }
  if (allZero(ssX)) fail('FORMAT');
  const { cipherText, sharedSecret } = ml_kem1024.encapsulate(recipient.kpk);
  const header = concat(MAGIC, [T_MSG], epk, cipherText, randomBytes(24), randomBytes(12));
  const ts = u64(now);
  const m = sigMsg(recipient.fp, sender.fp, ts, payload);
  const sig = ml_dsa87.sign(m, sender.dsk), sig2 = slh.sign(m, sender.ssk);
  if (sig.length !== SIG_LEN || sig2.length !== SLH_LEN) fail('FORMAT');
  const inner = concat(sender.fp, ts, u16(sig.length), sig, sig2, payload);
  const keys = hybridKeys(sharedSecret, ssX, header, recipient.fp);
  try { return concat(header, seal(keys, header, inner)); } finally { wipe(keys, inner); }
}
export function familyDecrypt(me, bytes, contacts) {
  if (!isKind(bytes, T_MSG) || bytes.length < H_MSG + BODY_MIN + 32) fail('FORMAT');
  const header = bytes.slice(0, H_MSG);
  const epk = header.subarray(5, 37), ct = header.subarray(37, 1605);
  let ssX;
  try { ssX = x25519.getSharedSecret(me.xsk, epk); } catch { fail('CANNOT_OPEN'); }
  if (allZero(ssX)) fail('CANNOT_OPEN');
  const ssK = ml_kem1024.decapsulate(ct, me.ksk); // implicit rejection: a bad capsule gives a random key
  const keys = hybridKeys(ssK, ssX, header, me.fp);
  let inner;
  try { inner = open(keys, header, bytes.subarray(H_MSG)); } catch { fail('CANNOT_OPEN'); } finally { wipe(keys); }
  if (inner.length < BODY_MIN || r16(inner, 24) !== SIG_LEN) fail('FORMAT');
  const sfp = inner.slice(0, 16), ts = inner.slice(16, 24);
  const sig = inner.slice(26, 26 + SIG_LEN), sig2 = inner.slice(26 + SIG_LEN, 26 + SIG_LEN + SLH_LEN), payload = inner.slice(26 + SIG_LEN + SLH_LEN);
  const sender = [...contacts, me].find((c) => eq(c.fp, sfp)) || null;
  let verified = false;
  if (sender) {
    const m = sigMsg(me.fp, sfp, ts, payload);
    try { verified = ml_dsa87.verify(sig, m, sender.dpk) === true && slh.verify(sig2, m, sender.spk) === true; } catch { verified = false; }
  }
  return { payload, sender: verified ? sender : null, claimedSender: sender, senderFp: sfp, verified, sentAt: r64(ts, 0) };
}

// ---------- Self-test (known answers computed from fixed inputs) ----------
// Checks key derivation (the fingerprint covers all four public keys), the vault, a stored family message
// (hybrid decryption and both signatures) and fresh round trips of ML-KEM, X25519 and ML-DSA.
// SLH-DSA signing is not repeated here to keep start-up light on phones; its verification is checked.
export async function selfTest(expected) {
  const id = identityFromSeed(new Uint8Array(32).fill(7), 'selftest');
  try {
    const okFp = fpHex(id.fp) === expected.fp;
    const box = await vaultEncrypt('self-test', packPayload({ data: u8('kinlattice self-test') }), null, { m: 8192, t: 1, p: 1 });
    const back = unpackPayload(await vaultDecrypt('self-test', box));
    const r = familyDecrypt(id, unb64(SELFTEST_MSG), []);
    const kat = r.verified && r.sentAt === SELFTEST_AT && td.decode(unpackPayload(r.payload).data) === 'kinlattice self-test';
    const { cipherText, sharedSecret } = ml_kem1024.encapsulate(id.kpk);
    const kem = eq(ml_kem1024.decapsulate(cipherText, id.ksk), sharedSecret);
    const e = x25519.utils.randomSecretKey();
    const dh = eq(x25519.getSharedSecret(e, id.xpk), x25519.getSharedSecret(id.xsk, x25519.getPublicKey(e)));
    const m = u8('kinlattice self-test signature');
    const dsa = ml_dsa87.verify(ml_dsa87.sign(m, id.dsk), m, id.dpk) && !ml_dsa87.verify(ml_dsa87.sign(m, id.dsk), u8('other'), id.dpk);
    return okFp && td.decode(back.data) === 'kinlattice self-test' && kat && kem && dh && dsa;
  } catch { return false; } finally { lockIdentity(id); }
}

// ---------- Passwords ----------
function randInt(n) { // unbiased (rejection sampling)
  const lim = Math.floor(0x100000000 / n) * n;
  for (;;) { const v = r32(randomBytes(4), 0); if (v < lim) return v % n; }
}
export function passphrase(n, sep = '-', lang = 'en') {
  const list = wl(lang), w = [];
  for (let i = 0; i < n; i++) w.push(list[randInt(list.length)]);
  return { text: w.join(sep), bits: n * 11 };
}
const SETS = { lower: 'abcdefghijkmnopqrstuvwxyz', upper: 'ABCDEFGHJKLMNPQRSTUVWXYZ', digits: '23456789', symbols: '!#$%&*+-=?@_' };
export function randomPassword(len, opts) {
  const pool = Object.keys(SETS).filter((k) => opts[k]).map((k) => SETS[k]).join('') || SETS.lower;
  let s = ''; for (let i = 0; i < len; i++) s += pool[randInt(pool.length)];
  return { text: s, bits: Math.floor(len * Math.log2(pool.length)) };
}

// Password strength: a cautious estimate in the spirit of zxcvbn. The password is split into the cheapest
// combination of known patterns (common passwords, dictionary words, years, repeats, sequences, keyboard rows);
// whatever is left is costed as random characters.
let RANK = null, DICT = null, PAIRS = null;
function tables() {
  if (RANK) return;
  RANK = new Map(); COMMON.split('\n').forEach((w, i) => RANK.has(w) || RANK.set(w, i + 1));
  DICT = new Set([...EN, ...ES.map((w) => w.normalize('NFC')), ...WEAK_WORDS.split('\n')].filter((w) => w.length >= 4));
  // letter pairs that real words use: random letters almost always contain a rare pair (jb, cj, qz…)
  const cnt = new Map();
  for (const w of [...EN, ...ES.map((x) => x.normalize('NFC')), ...WEAK_WORDS.split('\n')]) { // real words only: the common-password list is full of keyboard mashing
    for (const part of w.toLowerCase().split(/[^\p{L}]+/u)) for (let i = 1; i < part.length; i++) { const k = part[i - 1] + part[i]; cnt.set(k, (cnt.get(k) || 0) + 1); }
  }
  PAIRS = new Set([...cnt].filter(([, c]) => c >= 3).map(([k]) => k));
}
const LEET = { '@': 'a', '4': 'a', '8': 'b', '(': 'c', '3': 'e', '6': 'g', '1': 'i', '!': 'i', '|': 'l', '0': 'o', '$': 's', '5': 's', '7': 't', '+': 't', '2': 'z' };
const ROWS = ['qwertyuiop', 'asdfghjklñ', 'zxcvbnm', '1234567890', 'qwertzuiop', 'azertyuiop', '1qaz2wsx3edc4rfv5tgb', 'abcdefghijklmnopqrstuvwxyz'];
function patternBits(seg, segL, pool, whole) {
  const n = seg.length;
  let best = Infinity;
  const r = n >= 4 || whole ? RANK.get(seg) ?? RANK.get(segL) : 0; // 3-letter scraps of common passwords appear in random text too
  if (r) best = Math.min(best, Math.log2(r) + 1 + (seg !== segL ? 1 : 0));
  if (n >= 4 && (DICT.has(seg) || DICT.has(segL))) best = Math.min(best, 11 + (seg !== segL ? 1 : 0));
  if (/^(19|20)\d\d$/.test(seg)) best = Math.min(best, 7);
  if (/^(.)\1+$/.test(seg)) best = Math.min(best, Math.log2(pool) + Math.log2(n));
  if (/^(.+?)\1+$/.test(seg)) { const unit = seg.match(/^(.+?)\1+$/)[1]; best = Math.min(best, unit.length * Math.log2(pool) + Math.log2(n / unit.length)); }
  if (n >= 3 && ROWS.some((row) => row.includes(seg) || [...row].reverse().join('').includes(seg))) best = Math.min(best, 4 + Math.log2(n));
  return best;
}
const VOW = /[aeiouyáéíóúü]/g;
function wordLike(seg, lw) {
  if (!(seg === lw || seg === lw.toUpperCase() || seg === lw[0].toUpperCase() + lw.slice(1))) return false;
  const v = (lw.match(VOW) || []).length;
  if (!(v >= 1 && v >= lw.length * 0.2 && !/[^aeiouyáéíóúü]{5}/.test(lw))) return false;
  for (let i = 1; i < lw.length; i++) if (!PAIRS.has(lw[i - 1] + lw[i])) return false;
  return true;
}
export function estimateBits(pw) {
  if (!pw) return 0;
  tables();
  const s = String(pw).normalize('NFC');
  const words = s.trim().split(/[\s\-_.]+/).filter(Boolean).map((w) => w.toLowerCase().normalize('NFKD'));
  if (words.length >= 3 && (words.every((w) => EN.includes(w)) || words.every((w) => ES.includes(w)))) return words.length * 11;
  let pool = 0;
  if (/[a-zñáéíóúü]/.test(s)) pool += 26; if (/[A-ZÑÁÉÍÓÚÜ]/.test(s)) pool += 26; if (/\d/.test(s)) pool += 10;
  if (/[^\p{L}\p{N}]/u.test(s)) pool += 33; if (/[^\x00-\x7fñáéíóúüÑÁÉÍÓÚÜ]/.test(s)) pool += 100;
  pool = Math.max(pool, 10);
  const chars = Array.from(s), low = chars.map((c) => c.toLowerCase()), unl = low.map((c) => LEET[c] || c);
  const n = chars.length, best = new Array(n + 1).fill(Infinity); best[0] = 0;
  const randomBits = Math.log2(pool);
  const isL = chars.map((c) => /\p{L}/u.test(c)), SEP = new Set([' ', '-', '_', '.', ',']);
  for (let i = 1; i <= n; i++) {
    best[i] = best[i - 1] + (SEP.has(chars[i - 1]) ? 2 : randomBits); // separators between words are cheap to guess
    for (let j = Math.max(0, i - 30); j <= i - 1; j++) {
      const len = i - j;
      let c = len >= 3 ? patternBits(low.slice(j, i).join(''), unl.slice(j, i).join(''), pool, len === n) : Infinity;
      // a whole word between separators: assume a vocabulary of ~8,000 words (~1,000 for short ones)
      // only runs that look like real words count: normal casing, enough vowels, no long consonant clusters
      if ((j === 0 || !isL[j - 1]) && (i === n || !isL[i]) && isL.slice(j, i).every(Boolean) && wordLike(chars.slice(j, i).join(''), low.slice(j, i).join(''))) {
        c = Math.min(c, len <= 3 ? 10 : len <= 12 ? 13 + (chars[j] !== low[j] ? 1 : 0) : Infinity);
      }
      if (best[j] + c < best[i]) best[i] = best[j] + c;
    }
  }
  const upper = chars.filter((c) => c !== c.toLowerCase()).length;
  const caps = upper === 0 ? 0 : (upper === 1 && chars[0] !== chars[0].toLowerCase()) || upper === n ? 1 : Math.min(upper, n - upper);
  return Math.max(0, Math.round(best[n] + caps));
}
// Attacker with 10,000 GPUs at ~1,000 guesses/s each against Argon2id with 64 MiB
const UNITS = {
  en: ['seconds', 'minutes', 'hours', 'days', 'years', 'thousand years', 'million years', 'billion years', 'longer than the age of the universe'],
  es: ['segundos', 'minutos', 'horas', 'días', 'años', 'mil años', 'millones de años', 'mil millones de años', 'más que la edad del universo'],
};
export function crackTime(bits, lang = 'en', guessesPerSec = 1e7) {
  const u = UNITS[lang] || UNITS.en;
  const s = Math.pow(2, Math.max(bits - 1, 0)) / guessesPerSec, y = s / 31557600;
  if (s < 60) return u[0];
  if (s < 3600) return Math.round(s / 60) + ' ' + u[1];
  if (s < 86400) return Math.round(s / 3600) + ' ' + u[2];
  if (y < 1) return Math.round(s / 86400) + ' ' + u[3];
  if (y < 1e3) return Math.round(y) + ' ' + u[4];
  if (y < 1e6) return Math.round(y / 1e3) + ' ' + u[5];
  if (y < 1e9) return Math.round(y / 1e6) + ' ' + u[6];
  if (y < 1e12) return Math.round(y / 1e9) + ' ' + u[7];
  return u[8];
}
