# Run ZeroProof in GitHub Actions

ZeroProof ships a composite action at the repository root. It runs a job module,
writes a signed receipt, verifies that receipt with the key you trust, and
fails the job when the receipt is incomplete or not valid.

## Use the action

```yaml
- name: Run ZeroProof checks
  uses: kakarot700/zeroproof@v0.1.0
  with:
    job: jobs/daily-check.mjs
    key: ${{ runner.temp }}/zeroproof-key.json
    out: receipt.json
```

### Inputs

| Input | Required | Default | Meaning |
| --- | --- | --- | --- |
| `job` | yes | - | Path to the job module (`.mjs`). Relative paths are from the workspace. |
| `key` | no | empty | Path to a ZeroProof key file. When omitted, the action makes a one-run Ed25519 key under `RUNNER_TEMP`. |
| `out` | no | `zeroproof-receipt.json` | Path for the signed receipt JSON. |
| `prev` | no | empty | Path to the previous receipt. The action passes it to both `run` and `verify` to link and check the `prev` hash chain. |
| `pub` | no | the `key` file | Path to the trusted key file for pinned verification. |

If `key` is omitted, the action generates a one-run key outside the workspace.
That is useful for a smoke test, but it cannot verify receipts in later runs.
For real use, keep a key and pass it in.

The action exits with `0` only when the job produced a complete receipt and the
receipt passes pinned verification. An incomplete receipt, a bad signature, a
broken chain or a format error fails the step. A usage or file error also fails
the step.

**Never commit a real key file.** Store the key JSON as a repository or
environment secret, write it to `$RUNNER_TEMP` in an earlier step, and pass that
path as `key`. A job step that writes the key should use `umask 077` and must
not echo the file.

## Full scheduled workflow

This workflow runs a job every day, signs the receipt with a secret key, fails
the run when the receipt is incomplete, and uploads the receipt even when the
step fails.

```yaml
name: Daily checks

on:
  schedule:
    - cron: "0 7 * * *"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  zeroproof:
    runs-on: ubuntu-latest
    steps:
      - name: Check out repository
        uses: actions/checkout@v4

      - name: Set up Node.js 24
        uses: actions/setup-node@v4
        with:
          node-version: "24"

      - name: Write the signing key from a secret
        env:
          ZEROPROOF_KEY_JSON: ${{ secrets.ZEROPROOF_KEY_JSON }}
        run: |
          umask 077
          printf '%s\n' "$ZEROPROOF_KEY_JSON" > "$RUNNER_TEMP/zeroproof-key.json"

      - name: Run ZeroProof checks
        uses: kakarot700/zeroproof@v0.1.0
        with:
          job: jobs/daily-check.mjs
          key: ${{ runner.temp }}/zeroproof-key.json
          out: receipt.json

      - name: Upload the receipt
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: zeroproof-receipt
          path: receipt.json
          if-no-files-found: ignore
```

To create `ZEROPROOF_KEY_JSON`, make a key on your machine and paste the whole
JSON file into the repository secret:

```sh
npx zeroproof@0.1.0 keygen --out key.json
# Put the contents of key.json in the ZEROPROOF_KEY_JSON secret.
# Do not commit key.json.
```

If you prefer to use a public key that is different from the signing key file,
set the `pub` input to the path of a trusted key file. Normally the key file
itself is enough because the action verifies with its public half.

## Verify a receipt in CI without running a job

The package is also a CLI. This checks a receipt artifact against a trusted
public key:

```yaml
- uses: actions/setup-node@v4
  with:
    node-version: "24"
- run: npx --yes zeroproof@0.1.0 verify receipt.json --pub key.json
```

Exit code `0` means valid and complete. Exit code `2` means incomplete or not
valid. Exit code `1` means a usage or file error.

## Limits in CI

- Receipt files up to 1 MiB, key files up to 16 KiB, and at most 1000 expected
  checks per receipt.
- A receipt with a version other than `zeroproof/0.1` is an input error.
- `--prev previous.json` links receipts across runs. Store the previous receipt
  as an artifact or in a safe location, pass it as `prev`, and verify earlier
  receipts separately when you need the full history.

See [SPEC.md](SPEC.md) for the receipt format and verification rules.
