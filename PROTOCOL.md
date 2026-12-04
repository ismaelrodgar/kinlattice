# Kinlattice-1 format

All integers are big-endian. Every binary object starts with the 4-byte magic `KLT1` (`4b 4c 54 31`) and a 1-byte type. Objects are shared as Base64 between armor lines:

```
-----BEGIN KINLATTICE VAULT-----            type 1
-----BEGIN KINLATTICE FAMILY MESSAGE-----   type 2
-----BEGIN KINLATTICE PUBLIC KEY-----       type 3
```

Domain-separation labels are the ASCII strings `KINLATTICE-1/<name>`.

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
| zero padding | to a multiple of 256 |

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

Readers refuse `m` outside 8 MiB to 1 GiB, `t` outside 1–10 and `p` outside 1–4.

## Identity

A 32-byte random seed, shown to the user as 24 BIP-39 words (English or Spanish list). All keys derive from it:

```
d(info, n) = HKDF-SHA-512(seed, salt = "KINLATTICE-1", info, n)
X25519 secret     = d("x25519", 32)
ML-KEM-1024 seed  = d("ml-kem-1024", 64)
ML-DSA-87 seed    = d("ml-dsa-87", 32)
fingerprint       = SHA-256("KINLATTICE-1/fingerprint" || x25519_pk || mlkem_pk || mldsa_pk)[0..16]
```

The fingerprint is shown as six BIP-39 words (its first 66 bits) and as a 16-hex-digit code.

## Type 3: public key

`magic(4) type(1) nameLen(1) name x25519_pk(32) mlkem1024_pk(1568) mldsa87_pk(2592)`

## Type 2: family message

Header, 1657 bytes: `magic(4) type(1) recipientFp(16) ephemeralX25519(32) mlkemCiphertext(1568) nonceX(24) nonceG(12)`.

```
ssX = X25519(ephemeral_sk, recipient_x25519_pk)
(ct, ssK) = ML-KEM-1024.Encapsulate(recipient_mlkem_pk)
K = HKDF-SHA-512(ssK || ssX, salt = "KINLATTICE-1/hybrid", info = header, 64 bytes)
```

The encrypted body is `senderFp(16) sigLen(2) signature payload`, where

```
signature = ML-DSA-87.Sign(sender_sk, "KINLATTICE-1/signature" || recipientFp || senderFp || payload)
```

Signing before encrypting, with the recipient's fingerprint inside the signed bytes, means a valid message cannot be re-addressed to someone else. The recipient looks the sender up among their contacts by fingerprint and verifies the signature; an unknown sender or a bad signature is shown as unverified.

## Libraries

`@noble/post-quantum` (ML-KEM, ML-DSA), `@noble/curves` (X25519), `@noble/hashes` (Argon2id, HKDF, SHA-2), `@noble/ciphers` (XChaCha20-Poly1305, AES-GCM), `@scure/bip39` (word lists). Versions are pinned in `package.json`.
