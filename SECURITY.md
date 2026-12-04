# Security policy

Kinlattice is a public beta and has not had an independent security audit yet.

## What has been checked

- Unit tests and fuzzing on every change (`npm test`), and a two-way cross-check against independent Python implementations of every primitive (`npm run crossvalidate`).
- The offline file has a strict Content-Security-Policy: no network, no `eval`, only its own three scripts.
- Inputs are bounded: Argon2 cost parameters, name lengths, payload lengths and padding are checked before use.
- Keys are wiped from memory on lock, and the app locks itself after 5 minutes without activity.

## Weekly automated checks

Every Monday, GitHub Actions runs the whole verification suite again, even if nothing changed: unit tests, fuzzing with a new random seed and more than 60,000 corrupted inputs, the two-way cross-check against the independent Python implementations, and an audit of the dependencies. The same checks run on every change. Results are public in the [Actions](https://github.com/ismaelrodgar/kinlattice/actions) tab, and Dependabot reports vulnerable dependencies. These automated checks are not a substitute for an independent security audit.

## Known limits

- JavaScript cannot guarantee that every copy of a secret is erased from memory, and it cannot defend against a compromised browser, extension or operating system.
- The password strength meter is a cautious estimate, not a guarantee.
- A contact's fingerprint protects you only if you compare it by phone or in person.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private vulnerability reporting for this repository (the **Security** tab, then **Report a vulnerability**), and include:

- what you found and which file or function it affects;
- steps to reproduce it, ideally with a test case;
- the impact you expect.

You will get an acknowledgement as soon as possible. Fixes are released as a new `dist/index.html`, and reporters are credited unless they prefer otherwise.

## Scope

In scope: the cryptographic format in [PROTOCOL.md](PROTOCOL.md), key derivation, the vault, family messages, signature checks and anything in `src/`.

Out of scope: attacks that need malware already running on the user's device, lost passwords or recovery words, and the user's bank or exchange accounts.
