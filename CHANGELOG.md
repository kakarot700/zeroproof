# Changelog

All notable changes to ZeroProof are recorded here. The project follows
[Semantic Versioning](https://semver.org/) and the receipt format version in
`docs/SPEC.md`.

## 0.1.0 - 2026-12-22

First public release.

### Added

- Receipt format `zeroproof/0.1`: canonical JSON, Ed25519 signatures over the
  unsigned receipt body, an optional `prev` receipt hash chain, and a
  `complete` flag that must agree with the expected and reported checks.
- Node.js 24 CLI: `keygen`, `run`, `verify` and `show`, with exit codes `0`
  (complete and valid), `2` (incomplete or failed verification) and `1` (usage,
  input or internal error).
- Library with documented exports: `canonicalize`, `hashReceipt`,
  `signReceipt`, `verifyReceipt`, `runJob`, `keygen`, `loadKey`, `saveKey`,
  `hashEvidence` and `hashBytes`.
- Job recorder with `expect()`, `ok()`, `failed()`, `skipped()` and evidence
  hashing helpers.
- Composite GitHub Action at the repository root, with `job`, `key`, `out`,
  `prev` and `pub` inputs. It fails the job when the receipt is incomplete.
- CI workflow that runs the tests on Node.js 24 for pushes and pull requests,
  plus a smoke test of the composite action.
- Static website with a live two-run demo, an in-browser WebCrypto verifier,
  install commands, CLI quickstart, spec summary and limits. Includes Open
  Graph image, `robots.txt`, `sitemap.xml`, `404.html` and `_headers`.
- Documentation: rewritten README, `docs/CI.md`, `CONTRIBUTING.md`,
  `SECURITY.md`, `CODE_OF_CONDUCT.md` and this changelog.

### Hardened

- Atomic writes for keys and receipts: a temporary file in the same folder is
  written first, then renamed into place. Failed writes remove their temporary
  file.
- New key files are written with mode `0600` and never overwrite an existing
  file without `--force` / `{ force: true }`.
- Receipt file limit of 1 MiB, key file limit of 16 KiB and a limit of 1000
  checks per receipt. These are reference verifier limits, not format fields.
- Explicit unsupported receipt versions are input errors (exit `1`) in the CLI
  and format errors (never `COMPLETE`) in the library.
- Private key values are never printed, including in error messages.
- A receipt that fails verification never prints `COMPLETE`.

### Notes

- Zero npm dependencies. Node.js 24 or newer. ESM only. MIT license.
- Demo keys and demo receipts are public and for demonstrations only. They are
  not included in the npm package tarball.
