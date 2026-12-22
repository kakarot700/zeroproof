# Contributing to ZeroProof

Thanks for helping. ZeroProof is small on purpose: zero npm dependencies,
Node.js 24 or newer, ESM, and one receipt format that other languages can
implement from `docs/SPEC.md`.

## Before you start

- Open an issue for a bug or a design change before a large pull request.
- Do not report security problems in a public issue. See [SECURITY.md](SECURITY.md).
- Be respectful. See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Set up

You need Node.js 24 or newer and git. There is nothing to install.

```sh
git clone https://github.com/kakarot700/zeroproof.git
cd zeroproof
npm test
```

## Make a change

1. Keep zero npm dependencies. Use Node.js built-ins only.
2. `src/core.js` is the source for canonical JSON, format analysis and
   verification. After editing it, run:

   ```sh
   npm run sync:core
   ```

   `site/zeroproof-core.js` must stay a byte-identical copy for the browser.
   The test suite checks this.
3. Add or update tests under `test/` for behavior changes. Keep the fixed
   canonical test vector and the existing tests passing.
4. Do not change the format in `docs/SPEC.md` without a new version string.
   `zeroproof/0.1` is frozen. Add a new format version instead and keep the old
   verifier behavior.
5. Update `README.md`, `CHANGELOG.md` and, when relevant, `docs/CI.md` and
   `docs/SPEC.md`.
6. Run the full suite and a package check:

   ```sh
   npm test
   npm pack --dry-run
   ```

7. If you change `site/`, check the page in a real browser: demo runs A and B,
   the verifier, a malformed receipt, a tampered receipt and the 390px layout.
   The site must stay static, with no build step, no external fonts or CDNs,
   and no network requests.

## Commit and pull request

- Use a clear, short commit subject. Say why the change is needed in the body.
- Keep a pull request focused. One topic per pull request is easier to review.
- Describe what you changed and how you tested it.
- Do not commit real keys, secrets, personal data or generated receipts from
  real jobs. Demo keys must stay marked `"demo": true` and must keep the demo
  warning.

## Rebuilding demo data

```sh
npm run demo:build
```

This rewrites the two demo receipts, `site/demo-data.js` and the demo public
key field in `site/index.html`. It uses the public demo key in
`examples/demo-key.json` and should be deterministic.

## License

By contributing, you agree that your contribution is licensed under the MIT
License in [LICENSE](LICENSE).
