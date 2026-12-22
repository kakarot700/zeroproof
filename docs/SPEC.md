# ZeroProof receipt format

Version: `zeroproof/0.1`

ZeroProof is a signed receipt that an automated check really ran and covered
everything it was supposed to check. It makes a zero from a complete run
different from a zero from a broken run.

The core rule: **a missing expected check counts as not checked. A failed or
skipped check counts as not checked. Only a run where every expected check
finished `ok` may be marked complete.**

This document is the format and verification contract. The reference
implementation is in `src/core.js` (shared core) and `src/` (Node.js CLI and
library). `site/zeroproof-core.js` is a byte-identical copy of `src/core.js`
for the browser.

## 1. Receipt JSON

A receipt is one JSON object. It has exactly these top-level fields:

| Field | Type | Rule |
| --- | --- | --- |
| `v` | string | Must be `"zeroproof/0.1"`. |
| `job` | string | Short job id. Must not be empty or only whitespace. |
| `runId` | string | Unique id for this run. Must not be empty or only whitespace. |
| `createdAt` | string | ISO 8601 timestamp with a time zone, for example `2026-12-22T08:00:00.000Z`. |
| `expected` | array of strings | Check ids that must run. Not empty. Each id is unique and not empty. |
| `checks` | array of objects | One check entry per reported check. See below. |
| `complete` | boolean | True only when every expected id appears exactly once with status `"ok"`. |
| `prev` | string or null | `null` for a first receipt. Otherwise the hash of the previous receipt (section 5). |
| `signature` | string | Standard base64 Ed25519 signature over 64 bytes (section 4). |
| `publicKey` | string | Standard base64 raw Ed25519 public key over 32 bytes. |

No other top-level fields are allowed. All ten fields are required.

Reference verifier limits (section 11) are safety limits of the reference
implementation, not fields of the format.

### Check entries

Each item in `checks` is an object with exactly these fields:

| Field | Type | Rule |
| --- | --- | --- |
| `id` | string | Must be one of the ids in `expected`. Must not be empty or only whitespace. Each id appears at most once in `checks`. |
| `status` | string | `"ok"`, `"failed"` or `"skipped"`. |
| `count` | integer or null | `null`, or an integer from `0` to `9007199254740991` (JavaScript safe integer). |
| `note` | string | Short plain text. May be empty. |
| `evidenceHash` | string or null | `null`, or 64 lowercase hex characters: the SHA-256 of an evidence file. |

No other fields are allowed in a check entry. A `checks` entry whose `id` is
not in `expected` is a format error. A duplicate check id is a format error.

### Missing checks are allowed in a well-formed receipt

A well-formed receipt does not need an entry for every expected id. If one is
missing, `complete` must be `false`. This is how a signed receipt records a run
where a check never reported.

### The `complete` flag

`complete` is `true` if and only if:

1. every id in `expected` appears exactly once in `checks`, and
2. every one of those entries has `status` `"ok"`, and
3. there are no duplicate or unexpected check ids.

So a missing, failed or skipped check always gives `complete: false`, and an
empty `expected` list is not allowed. The `complete` field must agree with the
checks. A receipt where the flag disagrees is invalid, even if the signature
is valid.

Identifiers (`job`, `runId`, expected ids and check ids) must be non-empty,
must not be only whitespace, and must be well-formed Unicode text.

## 2. Canonical JSON

Hashing and signing use one canonical byte form. All implementations must
produce the same bytes for the same JSON value.

1. **Encoding:** UTF-8, no byte order mark.
2. **Whitespace:** none between tokens.
3. **Objects:** keys are sorted by Unicode code point, ascending, at every
   level. (This is also UTF-8 byte order and Python's `sort_keys` order. It is
   not JavaScript's default UTF-16 code-unit sort for characters above
   U+FFFF.)
4. **Arrays:** keep their order.
5. **Strings:** use JSON escapes only where needed. Escape `"` as `\"`,
   `\` as `\\`, and control characters U+0000 to U+001F as `\b`, `\f`, `\n`,
   `\r`, `\t`, or `\u00xx` with lowercase hex. Do **not** escape non-ASCII
   characters. Do not escape `/`. Strings must be well-formed Unicode; lone
   surrogates are not allowed.
6. **Booleans and null:** `true`, `false`, `null`.
7. **Numbers:** safe integers only, from `-(2^53 - 1)` to `2^53 - 1`. Write
   them in base 10 with no exponent and no plus sign. `-0` is written as `0`.
   Other numbers are rejected, not rounded. Receipt `count` values are
   therefore always exact across languages.

This subset is chosen so Python, Node.js and the browser agree exactly. For
example, Python's standard JSON encoder produces the same bytes for this
subset:

```python
import json

def canonical(value):
    # Use only for the ZeroProof subset: safe integers, no lone surrogates.
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
```

### Fixed canonical test vector

The same vector is stored in `test/vectors/canonical.json` and in
`site/zeroproof-core.js`. Tests check Node.js, the browser core and Python
against it.

Input value:

```json
{
  "z": [3, { "b": "é", "a": true }, null],
  "a": "line\nbreak \"quoted\" \\ slash / tab\t ctl:\u0001",
  "é": "café ☕ 😀",
  "n": -42,
  "empty": {},
  "list": ["☕", "😀"]
}
```

Canonical JSON (one line, exact bytes):

```text
{"a":"line\nbreak \"quoted\" \\ slash / tab\t ctl:\u0001","empty":{},"list":["☕","😀"],"n":-42,"z":[3,{"a":true,"b":"é"},null],"é":"café ☕ 😀"}
```

SHA-256 of the UTF-8 canonical bytes:

```text
d54a309ccfea7d09677be56db8ec3c8fc3a12160a905740f821c9517ee067a3e
```

The key order shows the sort: `a`, `empty`, `list`, `n`, `z`, `é`. The control
character U+0001 is escaped as `\u0001`; the line break is `\n`; the
backslash is `\\`; the tab is `\t`; `é`, `☕`, `😀`, `/`, and the spaces stay
as they are.

## 3. Receipt hash

The **receipt hash** is the lowercase SHA-256 hex digest of the canonical JSON
of the receipt **with its `signature` field removed**. All other fields,
including `publicKey`, `prev` and `complete`, are part of the hashed bytes.

The hash input is the same byte string as the signing input in section 4.

## 4. Signature

1. Make a copy of the receipt and remove the `signature` field.
2. Canonicalize the copy (section 2) and encode it as UTF-8. Call these bytes
   `M`.
3. Sign `M` with Ed25519. The result is 64 bytes, encoded as standard base64
   with padding. This is `signature`.
4. `publicKey` is the 32 raw bytes of the Ed25519 public key, encoded as
   standard base64 with padding.

The signature covers the whole unsigned receipt, including `publicKey`,
`prev`, `expected`, `checks` and `complete`. Changing any of them breaks the
signature.

The CLI uses `node:crypto` (`sign(null, M, privateKey)` and
`verify(null, M, publicKey, signature)`). The website uses WebCrypto
(`crypto.subtle.importKey("raw", ..., { name: "Ed25519" }, ...)` and
`crypto.subtle.verify`). Both must verify the same bytes.

### Trusted key and pinned verification

A signature only shows which key made it. To know who made it, the verifier
needs a public key that it trusts already.

- **Pinned:** the verifier is given a trusted public key. The receipt's
  `publicKey` must equal that key, and the signature is checked with it.
- **Not pinned:** no trusted key is given. The verifier uses `publicKey` from
  the receipt. It reports the signature as "self-signed / not pinned". This
  shows only that the receipt is self-consistent.

## 5. The `prev` hash chain

- A first receipt has `"prev": null`.
- To link a new receipt after receipt `P`, set `"prev"` to the receipt hash of
  `P` (section 3). Receipt `P`'s own signature is not part of that hash, by
  definition of the receipt hash.

When a verifier checks a receipt whose `prev` is not `null`, it needs the
previous receipt `P`:

1. Recompute the receipt hash of `P` and compare it with `receipt.prev`.
2. Check that `P` is well formed and that its `complete` flag agrees with its
   checks. `P` may be complete or incomplete.
3. Check that `P.publicKey` is the same key used for the current receipt and
   that `P`'s signature is valid under that key.
4. Do not check links before `P` in the same step. Earlier history needs the
   earlier receipts. A verifier must say that earlier history was not checked.

If `prev` is not `null` and no previous receipt is supplied, the chain is
**not checked**. The receipt cannot be reported as complete.

A new receipt should link only to a previous receipt that passes steps 2 and
3. The CLI checks this before it writes a receipt with `--prev`.

## 6. Verification procedure

Given a parsed receipt, an optional trusted public key, and an optional
previous receipt:

1. **Format.** Check every field, type, length and cross-reference in
   section 1. Collect all format errors.
2. **Canonical bytes.** Canonicalize the receipt without `signature`.
3. **Signature.** Choose the key as in section 4 and verify `signature` over
   the canonical bytes. If no trusted key is given, mark the result as not
   pinned. If a trusted key is given, it must equal `receipt.publicKey`.
4. **Chain.** Follow section 5.
5. **Complete flag.** Recompute what `complete` should be from `expected` and
   `checks`, and compare it with `receipt.complete`.
6. **Verdict.** The receipt is **valid** when it has no format errors, the
   `complete` flag agrees with the checks, the signature is valid, and the
   chain check passes. It is **COMPLETE** only when it is valid and every
   expected check appears exactly once with status `"ok"`. In every other case
   the verdict is **INCOMPLETE**.

The verdict `INCOMPLETE` covers two different facts, and a verifier must show
both:

- the receipt is validly signed, but missing, failed or skipped checks make
  the run incomplete; or
- the receipt is invalid: bad format, bad signature, bad `prev`, or a
  `complete` flag that disagrees with the checks.

A verifier must list missing, failed and skipped checks, plus any format,
signature or chain problem.

The CLI exit code for `verify` is `0` only for a valid, complete receipt. It
is `2` for a valid but incomplete receipt and for an invalid receipt, and `1`
for a usage or file read error.

## 7. Key file

The CLI stores keys in a JSON file:

```json
{
  "type": "zeroproof-key/0.1",
  "algorithm": "Ed25519",
  "publicKey": "base64 raw 32-byte public key",
  "privateKey": "base64 PKCS#8 DER private key",
  "demo": false
}
```

- `type` must be `"zeroproof-key/0.1"`.
- `algorithm` must be `"Ed25519"`.
- `publicKey` must be the raw 32-byte public key in standard base64.
- `privateKey` is the PKCS#8 DER private key in base64. It must match
  `publicKey`. A public-only copy may leave `privateKey` out for verification.
- `demo` is a boolean. A demo key must have `"demo": true` and should have a
  `warning` string. Demo keys are public and must never be used for real
  receipts. The CLI prints a warning when it signs with a demo key.

`keygen --out key.json` makes a normal key (`"demo": false`). Add `--demo` to
make a marked demo key. `--force` overwrites an existing file; without it,
`keygen` refuses to replace a key file.

Key files are written atomically (a temporary file in the same folder is
written first, then renamed into place) with mode `0600`, and a failed write
removes its temporary file. Key files larger than 16 KiB (`MAX_KEY_FILE_BYTES`,
section 11) are rejected when read.

## 8. CLI behavior for `run`

A job module default-exports a function. The CLI calls it with a recorder:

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

- `expect(...ids)` or `expect([ids])` declares expected checks. It may be
  called more than once, but only before the first report. At least one id is
  required.
- `ok`, `failed` and `skipped` report one expected id. `count`, `note` and
  `evidenceHash` are optional; defaults are `null`, `""` and `null`. A check id
  can be reported only once.
- `hashFile(path)` returns the lowercase SHA-256 hex of a file; pass it as
  `evidenceHash`. `hashText(text)` does the same for a string. The library also
exposes `hashEvidence(input)` for a file path, URL or bytes and `hashBytes`.
- A job error, unknown check id, duplicate report, late `expect`, missing
  `expect`, or more than 1000 expected checks is a job error: exit `1`, and no
  receipt is written.
- Otherwise the CLI writes a signed receipt atomically (a temporary file in the
  destination folder, then rename; a failed write removes the temporary file).
  Exit `0` when `complete` is true. Exit `2` when it is false, including when an
  expected check never reported.
- `--prev previous.json` sets `prev` to the receipt hash of a valid previous
  receipt signed by the same key. The previous receipt may be incomplete, but
  it must be well formed, have a `complete` flag that agrees with its checks,
  and be validly signed by the same key.
- Receipt files (the main receipt and any previous receipt) are limited to
  1 MiB and key files to 16 KiB. Files over a limit are input errors: exit `1`,
  and no receipt is written by `run`.
- A receipt JSON whose explicit `v` is a string other than `"zeroproof/0.1"` is
  an input error for `run --prev`, `verify` and `show`: exit `1`. This applies
  to the main receipt and to a `--prev` receipt. The library reports the same
  receipt as `INCOMPLETE` with a format error.
- `show` reads and prints a receipt but does not verify its signature. It also
  treats an explicit unsupported `v` as an input error (exit `1`).

The job id is the job file name without its extension. `runId` is a random
UUID and `createdAt` is the current UTC time in ISO 8601 form.

## 9. What ZeroProof does not prove

- It does **not** prove the job was honest. A job can report a wrong count or
  leave out a check it should have declared. ZeroProof checks the declared
  record, not the code or intent behind it.
- It does **not** prove the evidence is true. `evidenceHash` binds bytes to a
  check; the evidence still has to be trusted.
- It does **not** prove who signed, unless the verifier pins a trusted key.
- It does **not** prove the full chain history from one `prev` link.

## 10. Versioning

`v` is inside the signed body. Any change to fields, canonical JSON, hashing
or completeness rules needs a new version string. Receipts with another `v`
are format errors for `zeroproof/0.1`. In the CLI, a receipt with an explicit
unsupported `v` is an input error (exit `1`); in the library, `verifyReceipt`
returns `INCOMPLETE` with a format error.

## 11. Reference verifier limits

These limits protect the reference implementation. They are **not** fields of
the receipt format, are not signed, and do not change the fixed canonical test
vector. Other implementations may choose different limits; receipts within
these limits interoperate.

| Limit | Value | Where it applies |
| --- | --- | --- |
| `MAX_CHECKS` | `1000` | At most 1000 ids in `expected` and at most 1000 entries in `checks`. A recorder accepts at most 1000 expected ids per job. |
| `MAX_RECEIPT_BYTES` | `1048576` (1 MiB) | Receipt files read by the CLI: the main receipt and any `--prev` receipt. |
| `MAX_KEY_FILE_BYTES` | `16384` (16 KiB) | Key files read by the CLI and by `loadKeyFile()`. |

- A receipt with more than 1000 ids in `expected` or more than 1000 entries in
  `checks` gets a format error and can never be valid or `COMPLETE`.
- A job that tries to declare more than 1000 expected checks fails with exit
  `1`, and no receipt is written.
- A receipt or key file over its byte limit is an input error in the CLI:
  exit `1`, and no receipt is written by `run`.
- The values are constants in `src/core.js` and are exported by the library as
  `MAX_CHECKS`, `MAX_RECEIPT_BYTES` and `MAX_KEY_FILE_BYTES`.

## 12. Reference files

- `src/core.js`: canonical JSON, format analysis and verification
  orchestration. Plain JavaScript with no Node.js APIs.
- `site/zeroproof-core.js`: exact copy of `src/core.js` loaded by the browser.
  Run `npm run sync:core` after editing the source.
- `src/`: Node.js CLI and library. Crypto uses `node:crypto`.
- `site/app.js`: browser demo and verifier. Crypto uses WebCrypto Ed25519.
- `test/vectors/canonical.json`: fixed canonical test vector.
- `examples/receipts/`: two signed demo receipts and the demo key.
- `docs/CI.md`: GitHub Action inputs and example consumer workflows.
