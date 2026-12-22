# ZeroProof

**A zero needs proof.** ZeroProof makes signed receipts that prove automated checks really ran and covered every expected check, so a zero from a complete run no longer looks the same as a zero from a broken one.

[Live website](https://zeroproof-1e4.pages.dev) · [Spec](docs/SPEC.md) · [CI guide](docs/CI.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · MIT

- Version `0.1.0`, receipt format `zeroproof/0.1`
- Node.js 24 or newer, ESM, zero npm dependencies
- Ed25519 signatures and SHA-256 via `node:crypto`
- Static website with a live demo and an in-browser verifier

## The problem, in three lines

- A check that never ran can still show `0`.
- A timeout can look the same as an empty inbox.
- ZeroProof signs what ran, so you can tell them apart.

Core rule: **a missing expected check counts as not checked. A failed or skipped check counts as not checked. Only a run where every expected check finished `ok` is marked complete.**

## What it does not prove

ZeroProof proves the record is intact and the checks that the job declared really reported. **It does not prove the job was honest.** A job can report a wrong count or leave out a check it should have declared. `evidenceHash` ties a file to a check, but it does not make the file true. A signature shows who signed only when you pin a trusted public key. One `prev` link does not prove the whole history.

## Install

Requires Node.js 24 or newer. There are no npm dependencies to download.

```sh
# From npm (once the registry listing is live)
npm install zeroproof
npx zeroproof@0.1.0 --help

# From GitHub, with the v0.1.0 tag
npm install github:kakarot700/zeroproof#v0.1.0
npx zeroproof --version

# Or clone and run it directly
git clone https://github.com/kakarot700/zeroproof.git
cd zeroproof
npm test
node bin/zeroproof.js --version
```

If `npm install zeroproof` says the package is not found, the npm release has
not been published yet. Use the GitHub install or the clone above; both work
today.

## 60-second quickstart

These steps use `zeroproof` from an installed package. In a clone, replace
`zeroproof` with `node bin/zeroproof.js`.

```sh
# 1. Make a real key. Keep the file private; it is written with mode 0600.
zeroproof keygen --out key.json

# 2. Write a job. It declares every expected check before it reports any result.
cat > job.mjs <<'EOF'
export default async function (recorder) {
  recorder.expect("inbox", "spam");

  recorder.ok("inbox", { count: 0, note: "0 new messages" });
  recorder.failed("spam", { note: "timeout after 10s" });
}
EOF

# 3. Run it. Exit 0 = complete, 2 = incomplete, 1 = error.
zeroproof run job.mjs --key key.json --out receipt.json
# -> INCOMPLETE, exit 2

# 4. Verify with the key you trust. Exit 0 only when valid and complete.
zeroproof verify receipt.json --pub key.json
# -> INCOMPLETE, signature valid, failed: spam, exit 2

# 5. Short summary. This does not check the signature.
zeroproof show receipt.json
```

Change `recorder.failed("spam", ...)` to `recorder.ok("spam", { count: 0 })` and
run steps 3 and 4 again. Now both commands exit `0` and print `COMPLETE`.

Prefer no install at all? From a clone, this runs the bundled sample with the
public demo key:

```sh
node bin/zeroproof.js run examples/daily-mention-monitor.mjs --key examples/demo-key.json --out /tmp/receipt.json
# exit 0, COMPLETE

ZEROPROOF_DEMO_FAIL=1 node bin/zeroproof.js run examples/daily-mention-monitor.mjs --key examples/demo-key.json --out /tmp/receipt-a.json
# exit 2, INCOMPLETE (mastodon failed)
```

`examples/demo-key.json` and the public key on the website are **demo only**.
They are public and must never sign real receipts.

## CLI reference

```text
zeroproof keygen --out key.json [--demo] [--force]
zeroproof run <job.mjs> --key key.json --out receipt.json [--prev receipt.json]
zeroproof verify <receipt.json> [--pub key.json] [--prev receipt.json]
zeroproof show <receipt.json>
zeroproof --help | --version
```

| Command | What it does |
| --- | --- |
| `keygen` | Writes a new Ed25519 key file atomically with mode `0600`. It refuses to overwrite an existing file unless you pass `--force`. `--demo` marks a key for demos only. |
| `run` | Runs a job module with a recorder, signs the receipt and writes it atomically. Exit `0` when complete, `2` when incomplete, `1` on a usage, job or file error. |
| `verify` | Checks format, Ed25519 signature, `prev` chain, expected checks and the `complete` flag. Prints `COMPLETE` or `INCOMPLETE` plus signature, chain, missing, failed and skipped checks. Exit `0` only when valid and complete, `2` otherwise, `1` on a usage, input or file error. |
| `show` | Prints a short summary. It does not check the signature. |

Key rules:

- **Always pass `--pub key.json` to `verify` when you need to know who signed.**
  Without `--pub`, the public key inside the receipt is used and the output says
  `NOT PINNED`.
- `--prev previous.json` links a new receipt to the previous receipt hash.
  `verify` needs `--prev` whenever the receipt's `prev` is not `null`. To check
  earlier links, verify the earlier receipts as well.
- A missing expected check is not a usage error. It is a signed, incomplete
  receipt and exit code `2`.
- A receipt that fails verification never prints `COMPLETE`.
- Private key values are never printed, including in errors.
- Limits: receipt files up to 1 MiB, key files up to 16 KiB, and at most 1000
  expected checks per receipt. A receipt with a version other than
  `zeroproof/0.1` is an input error (exit `1`).
- Bad arguments, missing files, bad JSON, invalid key files and wrong key files
  are reported as clear errors with exit code `1`. A valid key that does not
  match the receipt is a verification failure (exit `2`, `INCOMPLETE`).

Jobs declare checks first, then report each check once:

```js
export default async function (recorder) {
  recorder.expect("news", "reddit", "mastodon"); // declare first

  recorder.ok("news", {
    count: 0,
    note: "0 new mentions",
    evidenceHash: await recorder.hashFile("news.json"),
  });
  recorder.ok("reddit", { count: 0 });
  recorder.failed("mastodon", { note: "timeout after 10s" });
  // or recorder.skipped("mastodon", { note: "not configured" })
}
```

`count` is `null` or a non-negative integer. `note` is a short string.
`evidenceHash` is `null` or a lowercase SHA-256 hex string. A job error, unknown
check id, duplicate report, late `expect()` or missing `expect()` exits `1`
and writes no receipt.

## Library

The package also exports a small, documented API for Node.js code. Every
export has JSDoc in `src/`; the stable entry points are listed in
[`src/index.js`](src/index.js).

```js
import {
  keygen,
  saveKey,
  loadKey,
  runJob,
  verifyReceipt,
  hashEvidence
} from "zeroproof";

// saveKey writes atomically with mode 0600 and refuses to overwrite.
await saveKey("key.json", keygen());
const key = await loadKey("key.json", { requirePrivate: true });

const receipt = await runJob({
  key,
  jobId: "inbox-check",
  prev: null,
  job: async (recorder) => {
    recorder.expect("inbox", "spam");
    recorder.ok("inbox", {
      count: 0,
      note: "0 new messages",
      evidenceHash: await hashEvidence("inbox.json") // file path, URL, or bytes
    });
    recorder.ok("spam", { count: 0 });
  }
});

// Pin the public key. Without publicKey, the report says NOT PINNED.
const report = await verifyReceipt(receipt, { publicKey: key.publicKey });
if (!report.ok) {
  console.error(report.issues.join("\n"));
  process.exit(2);
}
```

| Export | Purpose |
| --- | --- |
| `canonicalize(value)` | Canonical JSON text for the ZeroProof subset. |
| `hashReceipt(receipt)` | `Promise<string>` SHA-256 of the receipt body without `signature`. This is the value for the next receipt's `prev`. |
| `signReceipt(receipt, key)` | Build and sign a receipt from `{ job, expected, checks }` plus optional `runId`, `createdAt`, `prev`. `complete` is recomputed. |
| `verifyReceipt(receipt, { publicKey, previous })` | `Promise<report>` with `ok`, `valid`, `complete`, `verdict`, `signature`, `chain`, `analysis` and `issues`. `publicKey` may be a base64 key or a key object. |
| `runJob({ job, key, jobId, prev, runId, createdAt })` | `Promise<receipt>`. `job` is a job file path or a function that receives the recorder. `key` is a path or key object. |
| `keygen({ demo })` | Make a new Ed25519 key file object. |
| `loadKey(source, { requirePrivate })` | `Promise<key handle>` from a key file path, URL or in-memory key object. |
| `saveKey(filePath, key, { force })` | `Promise<string>` write a key file atomically with mode `0600`. |
| `hashEvidence(input)` | `Promise<string>` SHA-256 of a file path, URL, `Uint8Array`, `Buffer` or `ArrayBuffer`. |
| `hashBytes(bytes)` | SHA-256 hex of a `Uint8Array`, `Buffer` or `ArrayBuffer`. |

Low-level exports used by the CLI and tests (`validateKeyFile`, `loadKeyFile`,
`writeKeyFile`, `buildSignedReceipt`, `hashFile`, `hashText`, `createRecorder`,
`runJobFile`, formatters and constants) are also stable in 0.1.x.

```js
import { signReceipt, hashReceipt, loadKey } from "zeroproof";

const key = await loadKey("key.json", { requirePrivate: true });
const receipt = signReceipt({
  job: "manual-check",
  expected: ["inbox"],
  checks: [{ id: "inbox", status: "ok", count: 0, note: "checked by hand" }]
}, key);
console.log(await hashReceipt(receipt));
```

## GitHub Action

Use the composite action in any workflow. It runs the job, verifies the receipt
with the key you trust, and fails the job when the receipt is incomplete or not
valid.

```yaml
- name: Run ZeroProof checks
  uses: kakarot700/zeroproof@v0.1.0
  with:
    job: jobs/daily-check.mjs
    key: ${{ runner.temp }}/zeroproof-key.json
    out: receipt.json
```

| Input | Required | Default | Meaning |
| --- | --- | --- | --- |
| `job` | yes | - | Job module path, relative to the workspace. |
| `key` | no | empty | Key file path. If omitted, the action makes a one-run key under `RUNNER_TEMP`. |
| `out` | no | `zeroproof-receipt.json` | Output path for the signed receipt. |
| `prev` | no | empty | Previous receipt path for the `prev` chain. |
| `pub` | no | the key file | Trusted key file for pinned verification. |

For real use, write the key from a repository secret into `$RUNNER_TEMP` in an
earlier step, then pass that path as `key`. Never commit a real key. See
[docs/CI.md](docs/CI.md) for a full scheduled workflow with secret handling and
receipt upload.

## Demo receipts and website

Open the live website at [https://zeroproof-1e4.pages.dev](https://zeroproof-1e4.pages.dev).
It is fully static, uses no external fonts or CDNs, and works offline from
`site/index.html` or any static host.

Two signed receipts from a sample `daily-mention-monitor` job with three
expected sources (`news`, `reddit`, `mastodon`):

- [`examples/receipts/a-timeout.json`](examples/receipts/a-timeout.json):
  mastodon timed out and the other two returned 0. Verdict `INCOMPLETE`.
  **0 new does not count.**
- [`examples/receipts/b-all-ok.json`](examples/receipts/b-all-ok.json): all
  three returned 0. Verdict `COMPLETE`. **0 new, checked and empty.**

```sh
node bin/zeroproof.js verify examples/receipts/a-timeout.json --pub examples/demo-key.json   # exit 2, INCOMPLETE
node bin/zeroproof.js verify examples/receipts/b-all-ok.json --pub examples/demo-key.json   # exit 0, COMPLETE
node bin/zeroproof.js show examples/receipts/a-timeout.json
```

Serve the site locally with `npm run demo:site` (`http://localhost:3000/`). The
demo data is deterministic for the demo key and evidence files; rebuild it with
`npm run demo:build`. The page has the two signed demo runs verified live with
WebCrypto, an offline receipt verifier, the format in ten lines, a CLI
quickstart and the limits of what a receipt proves.

The demo receipts come from a **sample** monitor. Its evidence files are local
and its timeout is simulated with an environment variable. It shows the
receipt flow; it is not a real mention monitor.

## Tests

```sh
npm test
```

Tests use `node:test` and cover canonical JSON (including the fixed vector and
a Python cross-check), signing and verification, tampering, the hash chain, the
`complete` rule, CLI exit codes, key handling, safe limits, atomic writes, the
library API, the composite action definition and CI workflow, the static site,
and an offline install of the packed npm tarball in a clean folder.

## Project layout

```text
bin/zeroproof.js          CLI entry point
src/                      Node.js CLI, library, node:crypto and the shared core
site/                     Static website, browser copy of the core, verifier and OG image
docs/SPEC.md              Receipt format v0.1, verification rules and fixed test vector
docs/CI.md                GitHub Action inputs and example consumer workflows
examples/                 Sample job, local evidence, demo key and receipts
scripts/                  Core sync, demo rebuild and static site server
test/                     node:test tests, fixtures and canonical vector
action.yml                Composite GitHub Action
.github/workflows/ci.yml  CI: tests on Node.js 24 and an action smoke test
```

## Contributing

Issues and pull requests are welcome. Read
[CONTRIBUTING.md](CONTRIBUTING.md) first. Run `npm test` before you open a pull
request. After editing `src/core.js`, run `npm run sync:core` so the browser
copy in `site/zeroproof-core.js` stays identical. Do not report security
problems in a public issue; see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © Kakarot. Demo keys are for demos only. Receipts prove the
integrity of the record, not the honesty of the job.
