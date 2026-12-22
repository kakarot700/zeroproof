# Security policy

## Report a vulnerability privately

Do not open a public issue for a security problem.

Send a private report to **sy3089682@gmail.com** with:

- a short description of the problem and its impact;
- the version, commit or file where you saw it;
- steps or a small proof of concept to reproduce it;
- any suggested fix, if you have one.

Please include only the details needed to reproduce the problem. Do not send
real private keys, production receipts or other secrets.

This is a small project maintained by one person. I aim to acknowledge a report
within 3 business days and to agree on a fix and disclosure plan with you.
There is no bug bounty.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | yes |
| earlier | no |

## Scope and design notes

- Receipts use Ed25519 over canonical JSON. The private key never leaves the
  key file, except in memory when signing.
- Key files are written atomically with mode `0600`. Receipts are written
  atomically too.
- Private key values must never be printed. If you find a command, error path
  or log that prints one, treat it as a security bug.
- The CLI has reference verifier limits: receipt files up to 1 MiB, key files
  up to 16 KiB, and at most 1000 checks per receipt. Reports of limits that can
  be bypassed, excessive memory use or hangs within those bounds are welcome.
- A receipt that fails verification must never print `COMPLETE`.
- The website is static and runs verification in the browser with WebCrypto.
  It sends nothing to a server.

## What receipts do and do not prove

ZeroProof proves the **integrity of the record**: the receipt bytes were signed
by the key, the `complete` flag agrees with the checks, and every expected check
finished `ok`. It does **not** prove the honesty of the job. A job can report a
wrong count or leave out an expected check. `evidenceHash` binds bytes to a
check but does not make the evidence true. A signature shows who signed only
when the verifier pins a trusted public key. Do not describe a ZeroProof
receipt as proof that a zero is true.
