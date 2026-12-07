# Kinlattice-1 format

All integers are big-endian. Every binary object starts with the 4-byte magic `KLT1` (`4b 4c 54 31`) and a 1-byte type. Objects are shared as Base64 between armor lines:

```
-----BEGIN KINLATTICE VAULT-----            type 1
-----BEGIN KINLATTICE FAMILY MESSAGE-----   type 2
-----BEGIN KINLATTICE PUBLIC KEY-----       type 3
```

Domain-separation labels are the ASCII strings `KINLATTICE-1/<name>`.

Readers refuse an object whose magic or type is wrong, and armor whose BEGIN and END labels do not match each other and the type byte.

## Payload

Text and files share one plaintext layout, padded with zeros to a multiple of 256 bytes so the length leaks less:

| Field | Size |
| --- | --- |
| version (`01`) | 1 |
| kind (`01` text, `02` file) | 1 |
| name length, name (UTF-8) | 2 + n |
| MIME length, MIME (UTF-8) | 1 + m |
| data length | 4 |
| data | variable |
| zero padding | to a multiple of 256 (at least 1 byte) |

Readers check every length against the buffer and refuse padding that is not all zeros. Writers cut the name to 500 bytes and the MIME type to 255 bytes without splitting a UTF-8 character.

## Two symmetric layers

Every object that carries a payload ends its header with a 24-byte XChaCha nonce and a 12-byte GCM nonce. A 64-byte key `K` is split into `K1 = K[0..32]` and `K2 = K[32..64]`:

```
inner = XChaCha20-Poly1305(K1, nonceX, aad = header).encrypt(plaintext)
body  = AES-256-GCM(K2, nonceG, aad = header).encrypt(inner)
```

The whole header is authenticated by both layers.

## Type 1: vault (password)

Header, 63 bytes: `magic(4) type(1) m_KiB(4) t(1) p(1) salt(16) nonceX(24) nonceG(12)`.

```
ikm = Argon2id(NFC(password), salt, m = 65536 KiB, t = 3, p = 1, 32 bytes)
K   = HKDF-SHA-512(ikm, salt = none, info = "KINLATTICE-1/vault" || header, 64 bytes)
```

Readers refuse `m` outside 8–256 MiB, `t` outside 1–8, `p` outside 1–4 and `m < 8·p`, so a crafted block cannot freeze the device. Because the cost parameters are in the header, which is the HKDF info and the AAD, lowering them breaks the block.

## Identity

A 32-byte random seed, shown to the user as 24 BIP-39 words (English or Spanish list). All keys derive from it:

```
d(info, n) = HKDF-SHA-512(seed, salt = "KINLATTICE-1", info, n)
X25519 secret     = d("x25519", 32)
ML-KEM-1024 seed  = d("ml-kem-1024", 64)
ML-DSA-87 seed    = d("ml-dsa-87", 32)
SLH-DSA seed      = d("slh-dsa-sha2-192f", 72)   (SK.seed || SK.prf || PK.seed, FIPS 205 SLH-DSA-SHA2-192f)
contacts MAC key  = d("contacts-mac", 32)
fingerprint       = SHA-256("KINLATTICE-1/fingerprint" || x25519_pk || mlkem_pk || mldsa_pk || slhdsa_pk)[0..16]
```

The fingerprint is shown as six BIP-39 words (its first 66 bits) and as a 16-hex-digit code. The app stores the contact list with HMAC-SHA-256 under the contacts MAC key; on unlock, a list changed outside the app has every contact set back to “not verified”.

## Type 3: public key

`magic(4) type(1) nameLen(1) name x25519_pk(32) mlkem1024_pk(1568) mldsa87_pk(2592) slhdsa_pk(48)`

The name is at most 120 bytes of valid UTF-8 and is only a label: the fingerprint covers the keys, not the name. Readers refuse an ML-KEM key with any coefficient ≥ 3329 (the FIPS 203 modulus check) and an X25519 key that is zero or of small order.

## Type 2: family message

Header, 1641 bytes: `magic(4) type(1) ephemeralX25519(32) mlkemCiphertext(1568) nonceX(24) nonceG(12)`. The recipient is not named anywhere in the clear.

```
ssX = X25519(ephemeral_sk, recipient_x25519_pk)          (all-zero result refused)
(ct, ssK) = ML-KEM-1024.Encapsulate(recipient_mlkem_pk)
K = HKDF-SHA-512(ssK || ssX, salt = "KINLATTICE-1/hybrid", info = header || recipientFp, 64 bytes)
```

The encrypted body is `senderFp(16) sentAtMs(8) sigLen(2) mldsaSig(4627) slhdsaSig(35664) payload`, where

```
M         = "KINLATTICE-1/signature" || recipientFp || senderFp || sentAtMs || payload
mldsaSig  = ML-DSA-87.Sign(sender_mldsa_sk, M)                (FIPS 204, hedged)
slhdsaSig = SLH-DSA-SHA2-192f.Sign(sender_slhdsa_sk, M)       (FIPS 205, pure, empty context, hedged)
```

A message counts as signed only if **both** signatures verify. ML-DSA rests on module lattices; SLH-DSA rests only on the security of SHA-2. Forging a message therefore needs a break of two unrelated assumptions, so a future weakness in structured lattices (such as the theoretical quantum algorithms published in late 2026, which are slower than known attacks at standard sizes) does not by itself allow forgery. The SLH-DSA parameter set is SHA2-192f (NIST security category 3): the fast variant signs in well under a second on a phone and keeps a short text message under about 60,000 characters of armor, small enough to paste into a chat. Even category 3 for a hash-based scheme is a very conservative margin for a second, independent signature.

Signing before encrypting, with both fingerprints and the date inside the signed bytes, means a valid message cannot be re-addressed to someone else, and its date cannot be changed. The recipient looks the sender up among their contacts by fingerprint and verifies the signature; an unknown sender or a bad signature is shown as unverified and its content stays hidden until the user asks for it. The app warns when the signed date is more than 7 days old or more than 10 minutes in the future, to flag replays. A message that is not for this key, or has been changed, fails with a single error (`CANNOT_OPEN`), so the error does not reveal which.

## Verification

Every release is checked three ways (see `tests/`):

- unit tests: round trips, tampering of every field, wrong passwords, forged senders, replays, malformed keys;
- fuzzing: thousands of corrupted, truncated and random inputs must only fail with known errors;
- cross-validation: an independent Python implementation (argon2-cffi, cryptography, pycryptodome, kyber-py, dilithium-py, slh-dsa) derives the same keys from the same seeds, opens what JavaScript writes and writes what JavaScript opens.

## Libraries

`@noble/post-quantum` (ML-KEM, ML-DSA, SLH-DSA), `@noble/curves` (X25519), `@noble/hashes` (Argon2id, HKDF, SHA-2), `@noble/ciphers` (XChaCha20-Poly1305, AES-GCM), `@scure/bip39` (word lists). Versions are pinned in `package.json`.
