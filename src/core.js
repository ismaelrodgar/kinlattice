// Kinlattice-1: standard building blocks stacked in layers. Nothing home-made.
//
// Vault (password):  Argon2id (64 MiB, 3 passes) -> HKDF-SHA-512 -> XChaCha20-Poly1305 inside AES-256-GCM
// Family message:    ML-KEM-1024 + X25519 hybrid -> HKDF-SHA-512 -> the same two layers,
//                    plus an ML-DSA-87 signature from the sender, bound to the recipient.
// Identity:          32 random bytes = 24 BIP-39 words; every key is derived from them.
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { gcm } from '@noble/ciphers/aes.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { entropyToMnemonic, mnemonicToEntropy, validateMnemonic } from '@scure/bip39';
import { wordlist as EN } from '@scure/bip39/wordlists/english.js';
import { wordlist as ES } from '@scure/bip39/wordlists/spanish.js';

export const WORDS = { en: EN, es: ES };
const MAGIC = [0x4b, 0x4c, 0x54, 0x31]; // "KLT1"
const T_VAULT = 1, T_MSG = 2, T_PUB = 3;
export const TYPES = { VAULT: T_VAULT, MSG: T_MSG, PUB: T_PUB };
const te = new TextEncoder(), td = new TextDecoder('utf-8', { fatal: true });
const u8 = (s) => te.encode(s);
const L = (s) => u8('KINLATTICE-1/' + s); // domain separation labels
export const ARGON = { m: 65536, t: 3, p: 1 }; // 64 MiB, 3 passes
const wl = (lang) => WORDS[lang] || EN;

export function concat(...arrs) {
  let n = 0; for (const a of arrs) n += a.length;
  const out = new Uint8Array(n); let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
}
const u16 = (n) => new Uint8Array([(n >>> 8) & 255, n & 255]);
const u32 = (n) => new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const r16 = (b, o) => (b[o] << 8) | b[o + 1];
const r32 = (b, o) => ((b[o] << 24) >>> 0) + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3];
export function wipe(...arrs) { for (const a of arrs) if (a && a.fill) a.fill(0); }
function eq(a, b) { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; }

// ---------- Base64 and text armor ----------
export function b64(bytes) {
  let s = ''; for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
export function unb64(str) {
  const s = atob(str.replace(/[^A-Za-z0-9+/=]/g, ''));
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
  const m = t.match(/-----BEGIN KINLATTICE [A-Z ]+-----([\s\S]*?)-----END KINLATTICE/);
  let bytes;
  try { bytes = unb64(m ? m[1] : t); } catch { throw new Error('FORMAT'); }
  if (bytes.length < 6 || !MAGIC.every((v, i) => bytes[i] === v)) throw new Error('FORMAT');
  return bytes;
}
export const kindOf = (bytes) => bytes[4];

// ---------- Content (text or file), padded so the size leaks less ----------
export function packPayload({ kind = 'text', name = '', mime = '', data }) {
  const n = u8(name.slice(0, 200)), m = u8(mime.slice(0, 100));
  const head = concat([1, kind === 'file' ? 2 : 1], u16(n.length), n, [m.length], m, u32(data.length));
  const raw = concat(head, data);
  const padded = new Uint8Array(Math.ceil((raw.length + 1) / 256) * 256);
  padded.set(raw); return padded;
}
export function unpackPayload(p) {
  if (p[0] !== 1) throw new Error('FORMAT');
  let o = 2; const nl = r16(p, o); o += 2;
  const name = td.decode(p.subarray(o, o + nl)); o += nl;
  const ml = p[o]; o += 1; const mime = td.decode(p.subarray(o, o + ml)); o += ml;
  const len = r32(p, o); o += 4;
  if (o + len > p.length) throw new Error('FORMAT');
  return { kind: p[1] === 2 ? 'file' : 'text', name, mime, data: p.slice(o, o + len) };
}

// ---------- Two symmetric layers with independent keys ----------
// The header always ends with a 24-byte XChaCha nonce and a 12-byte GCM nonce; it is the AAD of both layers.
function seal(keys, header, plain) {
  const nx = header.subarray(header.length - 36, header.length - 12);
  const ng = header.subarray(header.length - 12);
  const inner = xchacha20poly1305(keys.subarray(0, 32), nx, header).encrypt(plain);
  return gcm(keys.subarray(32, 64), ng, header).encrypt(inner);
}
function open(keys, header, body) {
  const nx = header.subarray(header.length - 36, header.length - 12);
  const ng = header.subarray(header.length - 12);
  const inner = gcm(keys.subarray(32, 64), ng, header).decrypt(body);
  return xchacha20poly1305(keys.subarray(0, 32), nx, header).decrypt(inner);
}

// ---------- Password vault ----------
// Header (63 bytes): magic(4) type(1) m_KiB(4) t(1) p(1) salt(16) nonceX(24) nonceG(12)
async function passKeys(password, header, salt, m, t, p, onProgress) {
  const pw = u8(String(password).normalize('NFC'));
  const opts = { m, t, p, dkLen: 32, asyncTick: 20 };
  if (typeof onProgress === 'function') opts.onProgress = onProgress;
  const ikm = await argon2idAsync(pw, salt, opts);
  const keys = hkdf(sha512, ikm, undefined, concat(L('vault'), header), 64);
  wipe(pw, ikm); return keys;
}
export async function vaultEncrypt(password, payload, onProgress, params = ARGON) {
  const salt = randomBytes(16), nx = randomBytes(24), ng = randomBytes(12);
  const header = concat(MAGIC, [T_VAULT], u32(params.m), [params.t, params.p], salt, nx, ng);
  const keys = await passKeys(password, header, salt, params.m, params.t, params.p, onProgress);
  try { return concat(header, seal(keys, header, payload)); } finally { wipe(keys); }
}
export async function vaultDecrypt(password, bytes, onProgress) {
  if (bytes[4] !== T_VAULT || bytes.length < 63 + 32) throw new Error('FORMAT');
  const header = bytes.subarray(0, 63);
  const m = r32(header, 5), t = header[9], p = header[10];
  // refuse absurd cost parameters from a crafted block
  if (m < 8192 || m > 1048576 || t < 1 || t > 10 || p < 1 || p > 4) throw new Error('FORMAT');
  const keys = await passKeys(password, header, header.subarray(11, 27), m, t, p, onProgress);
  try { return open(keys, header, bytes.subarray(63)); }
  catch { throw new Error('BAD_KEY'); }
  finally { wipe(keys); }
}

// ---------- Family identity (32 bytes = 24 words) ----------
export function newSeed() { return randomBytes(32); }
export const seedToWords = (seed, lang = 'en') => entropyToMnemonic(seed, wl(lang));
export function wordsToSeed(words) {
  const w = String(words).normalize('NFKD').toLowerCase().trim().split(/\s+/).join(' ');
  for (const list of [EN, ES]) if (validateMnemonic(w, list)) return mnemonicToEntropy(w, list);
  throw new Error('BAD_WORDS');
}
export function identityFromSeed(seed, name) {
  const d = (info, n) => hkdf(sha512, seed, u8('KINLATTICE-1'), u8(info), n);
  const xsk = d('x25519', 32), kseed = d('ml-kem-1024', 64), dseed = d('ml-dsa-87', 32);
  const kem = ml_kem1024.keygen(kseed), dsa = ml_dsa87.keygen(dseed);
  wipe(kseed, dseed);
  const id = { name, xsk, xpk: x25519.getPublicKey(xsk), ksk: kem.secretKey, kpk: kem.publicKey, dsk: dsa.secretKey, dpk: dsa.publicKey };
  id.fp = fingerprint(id); return id;
}
export function fingerprint(k) { return sha256(concat(L('fingerprint'), k.xpk, k.kpk, k.dpk)).slice(0, 16); }
export function fpWords(fp, lang = 'en') {
  const list = wl(lang);
  let bits = ''; for (const b of fp) bits += b.toString(2).padStart(8, '0');
  const out = []; for (let i = 0; i < 6; i++) out.push(list[parseInt(bits.slice(i * 11, i * 11 + 11), 2)]);
  return out;
}
export const fpHex = (fp) => Array.from(fp, (b) => b.toString(16).padStart(2, '0')).join('');
export const fpCode = (fp) => fpHex(fp).slice(0, 16).toUpperCase().match(/.{4}/g).join('-');
// Public key: magic(4) type(1) nameLen(1) name x25519(32) ml-kem-1024(1568) ml-dsa-87(2592)
export function publicCode(id) {
  const n = u8(String(id.name).slice(0, 40));
  return concat(MAGIC, [T_PUB], [n.length], n, id.xpk, id.kpk, id.dpk);
}
export function parsePublic(bytes) {
  if (bytes[4] !== T_PUB) throw new Error('FORMAT');
  const nl = bytes[5]; let o = 6;
  const name = td.decode(bytes.subarray(o, o + nl)); o += nl;
  if (bytes.length !== o + 32 + 1568 + 2592) throw new Error('FORMAT');
  const k = { name, xpk: bytes.slice(o, o + 32), kpk: bytes.slice(o + 32, o + 1600), dpk: bytes.slice(o + 1600) };
  k.fp = fingerprint(k); return k;
}

// ---------- Family message: post-quantum hybrid + signature ----------
// Header: magic(4) type(1) recipientFp(16) ephemeralX25519(32) mlkemCiphertext(1568) nonceX(24) nonceG(12)
// Encrypted body: senderFp(16) sigLen(2) signature payload
const H_MSG = 4 + 1 + 16 + 32 + 1568 + 24 + 12;
function hybridKeys(ssK, ssX, header) {
  const keys = hkdf(sha512, concat(ssK, ssX), L('hybrid'), header, 64);
  wipe(ssK, ssX); return keys;
}
const sigMsg = (rfp, sfp, payload) => concat(L('signature'), rfp, sfp, payload);
export function familyEncrypt(sender, recipient, payload) {
  const esk = randomBytes(32), epk = x25519.getPublicKey(esk);
  const ssX = x25519.getSharedSecret(esk, recipient.xpk); wipe(esk);
  const { cipherText, sharedSecret } = ml_kem1024.encapsulate(recipient.kpk);
  const header = concat(MAGIC, [T_MSG], recipient.fp, epk, cipherText, randomBytes(24), randomBytes(12));
  const sig = ml_dsa87.sign(sigMsg(recipient.fp, sender.fp, payload), sender.dsk);
  const inner = concat(sender.fp, u16(sig.length), sig, payload);
  const keys = hybridKeys(sharedSecret, ssX, header);
  try { return concat(header, seal(keys, header, inner)); } finally { wipe(keys); }
}
export function familyDecrypt(me, bytes, contacts) {
  if (bytes[4] !== T_MSG || bytes.length < H_MSG + 32) throw new Error('FORMAT');
  const header = bytes.subarray(0, H_MSG);
  if (!eq(header.subarray(5, 21), me.fp)) throw new Error('NOT_FOR_ME');
  const epk = header.subarray(21, 53), ct = header.subarray(53, 1621);
  const ssK = ml_kem1024.decapsulate(ct, me.ksk);
  const ssX = x25519.getSharedSecret(me.xsk, epk);
  const keys = hybridKeys(ssK, ssX, header);
  let inner;
  try { inner = open(keys, header, bytes.subarray(H_MSG)); } catch { throw new Error('TAMPERED'); } finally { wipe(keys); }
  const sfp = inner.slice(0, 16), sl = r16(inner, 16);
  const sig = inner.subarray(18, 18 + sl), payload = inner.slice(18 + sl);
  const sender = [...contacts, me].find((c) => eq(c.fp, sfp)) || null;
  const verified = !!sender && ml_dsa87.verify(sig, sigMsg(me.fp, sfp, payload), sender.dpk);
  return { payload, sender, senderFp: sfp, verified };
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
const WEAK = ['password', 'contraseña', 'contrasena', 'qwerty', '123456', '1234', 'abc', 'admin', 'letmein', 'welcome', 'iloveyou', 'tequiero', 'hola', 'amor', 'familia', 'family', 'sevilla', 'betis', 'madrid', 'barcelona', 'españa', 'espana', 'cadiz', 'huelva', 'london', 'football'];
export function estimateBits(pw) {
  if (!pw) return 0;
  const s = pw.normalize('NFC'), low = s.toLowerCase();
  const words = s.trim().split(/[\s\-_.]+/).filter(Boolean).map((w) => w.toLowerCase().normalize('NFKD'));
  if (words.length >= 4 && (words.every((w) => EN.includes(w)) || words.every((w) => ES.includes(w)))) return words.length * 11;
  let pool = 0;
  if (/[a-zñ]/.test(s)) pool += 27; if (/[A-ZÑ]/.test(s)) pool += 27; if (/\d/.test(s)) pool += 10; if (/[^A-Za-zÑñ0-9]/.test(s)) pool += 20;
  let bits = s.length * Math.log2(Math.max(pool, 2)) * 0.55; // people don't choose at random
  if (WEAK.some((w) => low.replace(/\s/g, '').includes(w))) bits -= 20;
  if (/(19|20)\d\d/.test(s)) bits -= 8;
  if (/(.)\1\1/.test(s)) bits -= 6;
  return Math.max(0, Math.round(bits));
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
