# Security policy

Kinlattice is a public beta and has not had an independent security audit yet.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private vulnerability reporting for this repository (the **Security** tab, then **Report a vulnerability**), and include:

- what you found and which file or function it affects;
- steps to reproduce it, ideally with a test case;
- the impact you expect.

You will get an acknowledgement as soon as possible. Fixes are released as a new `dist/index.html`, and reporters are credited unless they prefer otherwise.

## Scope

In scope: the cryptographic format in [PROTOCOL.md](PROTOCOL.md), key derivation, the vault, family messages, signature checks and anything in `src/`.

Out of scope: attacks that need malware already running on the user's device, lost passwords or recovery words, and the user's bank or exchange accounts.
