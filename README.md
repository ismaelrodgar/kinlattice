# Kinlattice

[![CI](https://github.com/ismaelrodgar/kinlattice/actions/workflows/ci.yml/badge.svg)](https://github.com/ismaelrodgar/kinlattice/actions/workflows/ci.yml)

**A post-quantum shield for your family. Public beta.**

Kinlattice is a single web page that runs entirely in your browser. It helps a family check how exposed it is today, lock away secrets with post-quantum-grade encryption, and send each other signed messages that a scammer with a cloned voice cannot fake. Nothing is sent to any server.

The interface is in English and Spanish and picks the language of your device.

## What it does

| Section | What you get |
| --- | --- |
| My level | A weighted checklist (family, bank, email, phone, computer, crypto) with a 0–100 score and the three most urgent fixes |
| Vault | Encrypt text or files up to 25 MB with a password: Argon2id (64 MiB) + XChaCha20-Poly1305 inside AES-256-GCM |
| Family | Each relative creates a key from 24 recovery words. Messages and files use hybrid ML-KEM-1024 + X25519 and carry two signatures, ML-DSA-87 and SLH-DSA |
| Passwords | Random word phrases (English or Spanish, 11 bits per word) and random passwords, with crack-time estimates |
| Anti-scam protocol | A family code word, seven rules against the “child in trouble” and cloned-voice scams, and helplines in Spain |
| How it is built | The Kinlattice-1 layers and their limits, in plain words |

## Use it

1. Download [`dist/index.html`](dist/index.html).
2. Open it in an up-to-date browser (Chrome, Edge, Firefox or Safari).

No installation, no account, no network: the file carries its own fonts, and its Content-Security-Policy forbids any connection. It runs a self-test against known answers each time it opens.

## Why it is built this way

Kinlattice-1 does not invent any cryptography. It stacks NIST and IETF standards, each with an independent key, so an attacker would have to break all of them at once:

- **Key encapsulation:** ML-KEM-1024 (FIPS 203, the highest security level) combined with X25519.
- **Signatures:** two independent ones, ML-DSA-87 (FIPS 204, lattices) and SLH-DSA-SHA2-192f (FIPS 205, hash functions only, category 3), bound to both people and to a signed date. A message is accepted only if both are valid.
- **Symmetric layers:** XChaCha20-Poly1305 inside AES-256-GCM, with keys from HKDF-SHA-512.
- **Passwords:** Argon2id with 64 MiB of memory and 3 passes.

The full format is described in [PROTOCOL.md](PROTOCOL.md).

## What it does not do

- It does not protect your bank or exchange accounts: those live on their servers. The “My level” checklist is what protects them.
- It cannot help if malware already controls your device or browser.
- It does not sync between devices: each device keeps its own encrypted copy.
- If you lose a vault password or your 24 words, nobody can recover the data.
- It has not had an independent security audit yet. Treat it as a beta.

## Build and test

```bash
npm ci
npm test                # unit tests and fuzzing
npm run crossvalidate   # interoperability with independent Python implementations
npm run build           # writes dist/index.html
```

The cryptography comes from the dependency-free [noble](https://paulmillr.com/noble/) libraries by Paul Miller and from [scure-bip39](https://github.com/paulmillr/scure-bip39). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Paid editions

The beta stays free for personal use. Paid editions are in preparation: **Personal** and **Family** (up to 7 people), and **Small business**, **Business** and **Enterprise** for companies. To be told when they open, [join the waitlist](https://github.com/ismaelrodgar/kinlattice/issues/1).

## License

Kinlattice is **source-available, not open source**. It is released under the [PolyForm Strict License 1.0.0](LICENSE).

- **Allowed:** personal and non-commercial use, including by charities, schools and public institutions.
- **Not allowed:** selling it, commercial use, modified versions and redistribution.

The bundled third-party libraries and fonts keep their own licenses (MIT and SIL Open Font License 1.1).

Commercial editions (Family and Business) and commercial licenses are available from the author, [@ismaelrodgar](https://github.com/ismaelrodgar). “Kinlattice” is the project’s name and brand.

## Security

Every Monday the full test suite, fuzzing and cross-check run again automatically (see [SECURITY.md](SECURITY.md)). Please report vulnerabilities privately as described there.
