import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import path from "node:path";
import {
  buildSignedReceipt,
  canonicalizeReceipt,
  receiptHash,
  signCanonical,
  validateKeyFile,
  verifyReceipt
} from "../src/index.js";
import {
  COMPLETE_JOB,
  DEMO_KEY_PATH,
  DEMO_RECEIPTS_DIR,
  INCOMPLETE_JOB,
  ROOT,
  firstLine,
  makeRealKey,
  readJsonFile,
  runCli,
  tempDir,
  writeJson,
  writeText
} from "../test-utils/helpers.js";

function signedBase(key) {
  return buildSignedReceipt({
    job: "test-job",
    runId: "run-1",
    createdAt: "2026-12-22T00:00:00.000Z",
    expected: ["a", "b"],
    checks: [
      { id: "a", status: "ok", count: 0, note: "a ok", evidenceHash: null },
      { id: "b", status: "ok", count: 1, note: "b ok", evidenceHash: null }
    ],
    prev: null,
    privateKey: key.privateKey,
    publicKey: key.publicKey
  });
}

async function resign(receipt, key) {
  const copy = structuredClone(receipt);
  copy.signature = signCanonical(canonicalizeReceipt(copy), key.privateKey);
  return copy;
}

test("a valid complete receipt needs the pinned key for trust", async (t) => {
  const dir = await tempDir(t);
  const { keyPath } = await makeRealKey(dir);
  await writeText(path.join(dir, "complete.mjs"), COMPLETE_JOB);
  const run = runCli(["run", "complete.mjs", "--key", "key.json", "--out", "receipt.json"], { cwd: dir });
  assert.equal(run.code, 0, run.stderr);
  const receiptPath = path.join(dir, "receipt.json");

  const pinned = runCli(["verify", receiptPath, "--pub", keyPath]);
  assert.equal(pinned.code, 0, pinned.stderr);
  assert.equal(firstLine(pinned.stdout), "COMPLETE");
  assert.match(pinned.stdout, /signature: valid \(trusted key\)/);
  assert.match(pinned.stdout, /trust: pinned to the --pub key/);
  assert.match(pinned.stdout, /missing: none/);

  const unpinned = runCli(["verify", receiptPath]);
  assert.equal(unpinned.code, 0, unpinned.stderr);
  assert.equal(firstLine(unpinned.stdout), "COMPLETE");
  assert.match(unpinned.stdout, /signature: valid \(self-signed key, NOT PINNED\)/);
  assert.match(unpinned.stdout, /trust: NOT PINNED - used publicKey from the receipt/);

  const wrong = await makeRealKey(dir, "wrong-key.json");
  assert.notEqual(wrong.key.publicKey, (await readJsonFile(keyPath)).publicKey);
  const rejected = runCli(["verify", receiptPath, "--pub", wrong.keyPath]);
  assert.equal(rejected.code, 2, rejected.stderr);
  assert.equal(firstLine(rejected.stdout), "INCOMPLETE");
  assert.match(rejected.stdout, /signature: INVALID - the receipt was signed by a different key than the trusted key/);
  assert.match(rejected.stdout, /trust: pinned to the --pub key/);
  assert.match(rejected.stdout, /^issues:$/m);
  assert.match(rejected.stdout, /checks: 2 of 2 expected checks ok/);
  assert.equal(rejected.stderr, "");
});

test("the complete flag must agree with the checks, even under a valid signature", async (t) => {
  const dir = await tempDir(t);
  const { keyPath, key: keyData } = await makeRealKey(dir);
  const key = validateKeyFile(keyData);
  const base = signedBase(key);

  const good = await verifyReceipt(base, { publicKey: key.publicKey });
  assert.equal(good.valid, true);
  assert.equal(good.complete, true);
  assert.equal(good.verdict, "COMPLETE");
  assert.equal(good.analysis.expectedComplete, true);
  assert.equal(good.analysis.completeAgrees, true);

  // A honestly built receipt with a missing check is valid, but incomplete.
  const validIncomplete = buildSignedReceipt({
    job: "test-job",
    runId: "run-2",
    createdAt: "2026-12-22T00:00:01.000Z",
    expected: ["a", "b"],
    checks: [base.checks[0]],
    prev: null,
    privateKey: key.privateKey,
    publicKey: key.publicKey
  });
  assert.equal(validIncomplete.complete, false);
  const incomplete = await verifyReceipt(validIncomplete, { publicKey: key.publicKey });
  assert.equal(incomplete.valid, true);
  assert.equal(incomplete.signature.valid, true);
  assert.equal(incomplete.complete, false);
  assert.equal(incomplete.ok, false);
  assert.equal(incomplete.verdict, "INCOMPLETE");
  assert.deepEqual(incomplete.analysis.missing, ["b"]);
  assert.ok(incomplete.issues.includes("missing checks: b"));

  // All checks are ok, but complete says false. Re-sign it so the signature
  // is valid; the flag still disagrees with the checks.
  const underClaim = await resign({ ...base, complete: false }, key);
  const underReport = await verifyReceipt(underClaim, { publicKey: key.publicKey });
  assert.equal(underReport.signature.valid, true);
  assert.equal(underReport.analysis.completeAgrees, false);
  assert.equal(underReport.valid, false);
  assert.equal(underReport.complete, false);
  assert.equal(underReport.verdict, "INCOMPLETE");
  assert.ok(underReport.issues.includes("the complete flag does not agree with the checks"));

  await writeJson(path.join(dir, "under-claim.json"), underClaim);
  const underCli = runCli(["verify", path.join(dir, "under-claim.json"), "--pub", keyPath]);
  assert.equal(underCli.code, 2, underCli.stderr);
  assert.equal(firstLine(underCli.stdout), "INCOMPLETE");
  assert.match(underCli.stdout, /signature: valid \(trusted key\)/);
  assert.match(underCli.stdout, /the complete flag does not agree with the checks/);

  // Missing checks, but complete says true. Re-sign it: the signature is
  // valid, but the flag lies and the missing checks are listed.
  const overClaim = await resign(
    { ...base, expected: ["a", "b", "c"], checks: [base.checks[0]], complete: true },
    key
  );
  const overReport = await verifyReceipt(overClaim, { publicKey: key.publicKey });
  assert.equal(overReport.signature.valid, true);
  assert.equal(overReport.analysis.expectedComplete, false);
  assert.equal(overReport.analysis.completeAgrees, false);
  assert.deepEqual(overReport.analysis.missing, ["b", "c"]);
  assert.equal(overReport.valid, false);
  assert.equal(overReport.verdict, "INCOMPLETE");
});

test("changing a signed field breaks the signature", async (t) => {
  const dir = await tempDir(t);
  const { keyPath, key: keyData } = await makeRealKey(dir);
  const key = validateKeyFile(keyData);
  const base = signedBase(key);

  const tampered = structuredClone(base);
  tampered.checks[1].note = "changed after signing";
  const report = await verifyReceipt(tampered, { publicKey: key.publicKey });
  assert.equal(report.signature.checked, true);
  assert.equal(report.signature.valid, false);
  assert.match(report.signature.reason, /does not match the receipt bytes/);
  assert.equal(report.analysis.formatErrors.length, 0);
  assert.equal(report.analysis.completeAgrees, true);
  assert.equal(report.valid, false);
  assert.equal(report.verdict, "INCOMPLETE");
  assert.ok(report.issues.some((issue) => /^signature: the signature does not match/.test(issue)));

  const tamperedPath = path.join(dir, "tampered.json");
  await writeJson(tamperedPath, tampered);
  const viaCli = runCli(["verify", tamperedPath, "--pub", keyPath]);
  assert.equal(viaCli.code, 2, viaCli.stderr);
  assert.equal(firstLine(viaCli.stdout), "INCOMPLETE");
  assert.match(viaCli.stdout, /signature: INVALID - the signature does not match the receipt bytes/);
  assert.match(viaCli.stdout, /issues:/);

  // Changing only the complete flag also breaks the signature.
  const flipped = structuredClone(base);
  flipped.complete = false;
  const flippedReport = await verifyReceipt(flipped, { publicKey: key.publicKey });
  assert.equal(flippedReport.signature.valid, false);
  assert.equal(flippedReport.verdict, "INCOMPLETE");

  // The original is still complete. Nothing was mutated in place.
  const original = await verifyReceipt(base, { publicKey: key.publicKey });
  assert.equal(original.verdict, "COMPLETE");
});

test("format errors keep a receipt invalid even when the signature is valid", async (t) => {
  const dir = await tempDir(t);
  const key = validateKeyFile((await makeRealKey(dir)).key);
  const base = signedBase(key);

  const cases = [
    {
      name: "extra top-level field",
      mutate: (r) => { r.extra = true; },
      pattern: /unexpected field: extra/,
      reSign: true,
      signatureValid: true
    },
    {
      name: "empty expected",
      mutate: (r) => { r.expected = []; r.checks = []; r.complete = false; },
      pattern: /expected must contain at least one check id/,
      reSign: true,
      signatureValid: true
    },
    {
      name: "duplicate expected id",
      mutate: (r) => { r.expected = ["a", "a"]; r.checks = [r.checks[0]]; r.complete = false; },
      pattern: /duplicate expected check id: a/,
      reSign: true,
      signatureValid: true
    },
    {
      name: "duplicate check id",
      mutate: (r) => {
        r.checks = [r.checks[0], { ...r.checks[0], note: "copy" }];
        r.complete = false;
      },
      pattern: /duplicate check id: a/,
      reSign: true,
      signatureValid: true
    },
    {
      name: "unexpected check id",
      mutate: (r) => {
        r.checks.push({ id: "c", status: "ok", count: 0, note: "", evidenceHash: null });
        r.complete = true;
      },
      pattern: /check id is not in expected: c/,
      reSign: true,
      signatureValid: true
    },
    {
      name: "bad note type",
      mutate: (r) => { r.checks[0].note = 42; },
      pattern: /note must be a string/,
      reSign: true,
      signatureValid: true
    },
    {
      name: "extra check field",
      mutate: (r) => { r.checks[0].extra = 1; },
      pattern: /unexpected field: checks\[0\]\.extra/,
      reSign: true,
      signatureValid: true
    },
    {
      name: "bad evidence hash",
      mutate: (r) => { r.checks[0].evidenceHash = "ABC"; },
      pattern: /evidenceHash must be null or a lowercase sha256 hex string/,
      reSign: true,
      signatureValid: true
    },
    {
      name: "bad version",
      mutate: (r) => { r.v = "zeroproof/0.2"; },
      pattern: /v must be "zeroproof\/0\.1"/,
      reSign: true,
      signatureValid: true
    },
    {
      name: "bad timestamp",
      mutate: (r) => { r.createdAt = "2026-02-31T00:00:00Z"; },
      pattern: /createdAt must be an ISO 8601/,
      reSign: true,
      signatureValid: true
    },
    {
      name: "float count",
      mutate: (r) => { r.checks[0].count = 1.5; },
      pattern: /count must be null or a non-negative safe integer/,
      reSign: false,
      signatureValid: false
    },
    {
      name: "bad publicKey length",
      mutate: (r) => { r.publicKey = "AAAA"; },
      pattern: /publicKey must be standard base64 for 32 bytes/,
      reSign: true,
      signatureValid: false
    },
    {
      name: "bad signature format",
      mutate: (r) => { r.signature = "AAAA"; },
      pattern: /signature must be standard base64 for 64 bytes/,
      reSign: false,
      signatureValid: false
    }
  ];

  for (const testCase of cases) {
    const mutated = structuredClone(base);
    testCase.mutate(mutated);
    const target = testCase.reSign ? await resign(mutated, key) : mutated;
    const report = await verifyReceipt(target, { publicKey: key.publicKey });
    assert.ok(
      report.analysis.formatErrors.some((error) => testCase.pattern.test(error)),
      testCase.name + ": " + JSON.stringify(report.analysis.formatErrors)
    );
    assert.equal(report.signature.valid, testCase.signatureValid, testCase.name + ": signature validity");
    assert.equal(report.valid, false, testCase.name + ": must not be valid");
    assert.equal(report.ok, false, testCase.name + ": must not be ok");
    assert.equal(report.verdict, "INCOMPLETE", testCase.name + ": verdict");
  }
});

test("prev links receipts in a hash chain and verify needs the previous receipt", async (t) => {
  const dir = await tempDir(t);
  const { keyPath, key: keyData } = await makeRealKey(dir);
  const key = validateKeyFile(keyData);

  await writeText(path.join(dir, "first.mjs"), INCOMPLETE_JOB);
  await writeText(path.join(dir, "second.mjs"), COMPLETE_JOB);

  // The first receipt is incomplete but validly signed. It can still be a
  // link in a chain, because its signature and complete flag are correct.
  const firstRun = runCli(["run", "first.mjs", "--key", "key.json", "--out", "first.json"], { cwd: dir });
  assert.equal(firstRun.code, 2, firstRun.stderr);
  const first = await readJsonFile(path.join(dir, "first.json"));
  assert.equal(first.complete, false);
  assert.equal(first.prev, null);

  const secondRun = runCli(
    ["run", "second.mjs", "--key", "key.json", "--out", "second.json", "--prev", "first.json"],
    { cwd: dir }
  );
  assert.equal(secondRun.code, 0, secondRun.stderr);
  assert.equal(firstLine(secondRun.stdout), "COMPLETE");
  const second = await readJsonFile(path.join(dir, "second.json"));
  assert.equal(second.prev, await receiptHash(first));
  assert.equal(second.complete, true);

  const chained = runCli(
    ["verify", "second.json", "--pub", "key.json", "--prev", "first.json"],
    { cwd: dir }
  );
  assert.equal(chained.code, 0, chained.stderr);
  assert.equal(firstLine(chained.stdout), "COMPLETE");
  assert.match(chained.stdout, /signature: valid \(trusted key\)/);
  assert.match(chained.stdout, /chain: ok - matches the previous receipt and its signature is valid/);

  const withoutPrevious = runCli(["verify", "second.json", "--pub", "key.json"], { cwd: dir });
  assert.equal(withoutPrevious.code, 2, withoutPrevious.stderr);
  assert.equal(firstLine(withoutPrevious.stdout), "INCOMPLETE");
  assert.match(withoutPrevious.stdout, /signature: valid \(trusted key\)/);
  assert.match(withoutPrevious.stdout, /chain: NOT CHECKED - prev is set; the previous receipt is needed to check the chain/);
  assert.match(withoutPrevious.stdout, /checks: 2 of 2 expected checks ok/);
  assert.match(withoutPrevious.stdout, /missing: none/);

  const tamperedFirst = structuredClone(first);
  tamperedFirst.checks[0].note = "tampered";
  await writeJson(path.join(dir, "first-tampered.json"), tamperedFirst);

  const wrongHash = runCli(
    ["verify", "second.json", "--pub", "key.json", "--prev", "first-tampered.json"],
    { cwd: dir }
  );
  assert.equal(wrongHash.code, 2, wrongHash.stderr);
  assert.equal(firstLine(wrongHash.stdout), "INCOMPLETE");
  assert.match(wrongHash.stdout, /chain: INVALID - prev does not match the hash of the previous receipt/);

  const runFromTampered = runCli(
    ["run", "second.mjs", "--key", "key.json", "--out", "third.json", "--prev", "first-tampered.json"],
    { cwd: dir }
  );
  assert.equal(runFromTampered.code, 1, runFromTampered.stderr);
  assert.match(runFromTampered.stderr, /Previous receipt signature is invalid/);
  assert.equal(existsSync(path.join(dir, "third.json")), false);

  // A previous receipt signed by another key is rejected for a new link.
  const other = await makeRealKey(dir, "other-key.json");
  const otherRun = runCli(
    ["run", "second.mjs", "--key", "other-key.json", "--out", "other-receipt.json"],
    { cwd: dir }
  );
  assert.equal(otherRun.code, 0, otherRun.stderr);
  const otherReceipt = await readJsonFile(path.join(dir, "other-receipt.json"));
  assert.equal(otherReceipt.publicKey, other.key.publicKey);

  const runFromOtherKey = runCli(
    ["run", "second.mjs", "--key", "key.json", "--out", "fourth.json", "--prev", "other-receipt.json"],
    { cwd: dir }
  );
  assert.equal(runFromOtherKey.code, 1, runFromOtherKey.stderr);
  assert.match(runFromOtherKey.stderr, /Previous receipt was signed by a different key than the key file/);
  assert.equal(existsSync(path.join(dir, "fourth.json")), false);

  // Even a correct prev hash cannot hide a previous receipt signed by a
  // different key: verify checks the previous signature under the same key.
  const relinked = await resign({ ...second, prev: await receiptHash(otherReceipt) }, key);
  await writeJson(path.join(dir, "relinked.json"), relinked);
  const mixedKeyChain = runCli(
    ["verify", "relinked.json", "--pub", "key.json", "--prev", "other-receipt.json"],
    { cwd: dir }
  );
  assert.equal(mixedKeyChain.code, 2, mixedKeyChain.stderr);
  assert.equal(firstLine(mixedKeyChain.stdout), "INCOMPLETE");
  assert.match(
    mixedKeyChain.stdout,
    /chain: INVALID - the previous receipt was signed by a different key than the trusted key/
  );
  assert.match(mixedKeyChain.stdout, /signature: valid \(trusted key\)/);
});

test("committed demo receipts match the demo key and give the two verdicts", async () => {
  const demoKey = await readJsonFile(DEMO_KEY_PATH);
  assert.equal(demoKey.demo, true);
  assert.match(demoKey.warning, /DEMO KEY ONLY/);

  await import("../site/demo-data.js");
  const demo = globalThis.ZeroProofDemo;
  assert.ok(demo);
  assert.equal(demo.publicKey, demoKey.publicKey);
  assert.match(demo.keyNotice, /DEMO KEY ONLY/);
  assert.equal(demo.job, "daily-mention-monitor");

  const fileA = await readJsonFile(path.join(DEMO_RECEIPTS_DIR, "a-timeout.json"));
  const fileB = await readJsonFile(path.join(DEMO_RECEIPTS_DIR, "b-all-ok.json"));
  assert.deepEqual(demo.receipts.a.receipt, fileA);
  assert.deepEqual(demo.receipts.b.receipt, fileB);
  assert.equal(fileA.publicKey, demoKey.publicKey);
  assert.equal(fileB.publicKey, demoKey.publicKey);

  const key = validateKeyFile(demoKey);
  const reportA = await verifyReceipt(fileA, { publicKey: key.publicKey });
  assert.equal(reportA.verdict, "INCOMPLETE");
  assert.equal(reportA.valid, true);
  assert.equal(reportA.complete, false);
  assert.equal(reportA.signature.valid, true);
  assert.equal(reportA.signature.trust, "pinned");
  assert.equal(reportA.analysis.completeAgrees, true);
  assert.equal(reportA.analysis.expectedComplete, false);
  assert.deepEqual(reportA.analysis.expected, ["news", "reddit", "mastodon"]);
  assert.deepEqual(reportA.analysis.missing, []);
  assert.deepEqual(reportA.analysis.failed, ["mastodon"]);
  assert.deepEqual(reportA.analysis.skipped, []);
  assert.equal(reportA.analysis.okCount, 2);
  assert.equal(fileA.checks.filter((check) => check.status === "ok").length, 2);
  assert.ok(fileA.checks.filter((check) => check.status === "ok").every((check) => check.count === 0));
  const failedCheck = fileA.checks.find((check) => check.id === "mastodon");
  assert.equal(failedCheck.status, "failed");
  assert.equal(failedCheck.count, null);
  assert.match(failedCheck.note, /timeout after 10s/);

  const reportB = await verifyReceipt(fileB, { publicKey: key.publicKey });
  assert.equal(reportB.verdict, "COMPLETE");
  assert.equal(reportB.valid, true);
  assert.equal(reportB.complete, true);
  assert.equal(reportB.signature.valid, true);
  assert.equal(reportB.analysis.expectedComplete, true);
  assert.equal(reportB.analysis.completeAgrees, true);
  assert.equal(reportB.analysis.okCount, 3);
  assert.deepEqual(reportB.analysis.missing, []);
  assert.deepEqual(reportB.analysis.failed, []);
  assert.deepEqual(reportB.analysis.skipped, []);
  assert.equal(fileB.checks.length, 3);
  assert.ok(fileB.checks.every((check) => check.status === "ok" && check.count === 0 && check.note === "0 new mentions"));
  assert.ok(fileB.checks.every((check) => /^[0-9a-f]{64}$/.test(check.evidenceHash)));

  const cliA = runCli(["verify", path.join(DEMO_RECEIPTS_DIR, "a-timeout.json"), "--pub", DEMO_KEY_PATH]);
  assert.equal(cliA.code, 2, cliA.stderr);
  assert.equal(firstLine(cliA.stdout), "INCOMPLETE");
  assert.match(cliA.stdout, /signature: valid \(trusted key\)/);
  assert.match(cliA.stdout, /checks: 2 of 3 expected checks ok/);
  assert.match(cliA.stdout, /missing: none/);
  assert.match(cliA.stdout, /failed: mastodon/);
  assert.equal(cliA.stderr, "");

  const cliB = runCli(["verify", path.join(DEMO_RECEIPTS_DIR, "b-all-ok.json"), "--pub", DEMO_KEY_PATH]);
  assert.equal(cliB.code, 0, cliB.stderr);
  assert.equal(firstLine(cliB.stdout), "COMPLETE");
  assert.match(cliB.stdout, /signature: valid \(trusted key\)/);
  assert.match(cliB.stdout, /checks: 3 of 3 expected checks ok/);
  assert.match(cliB.stdout, /missing: none/);
  assert.match(cliB.stdout, /failed: none/);
  assert.equal(cliB.stderr, "");
});

test("the website is static, offline, and includes the demo public key", async () => {
  const demoKey = await readJsonFile(DEMO_KEY_PATH);
  const html = await readFile(path.join(ROOT, "site", "index.html"), "utf8");
  const css = await readFile(path.join(ROOT, "site", "styles.css"), "utf8");
  const app = await readFile(path.join(ROOT, "site", "app.js"), "utf8");
  const demoData = await readFile(path.join(ROOT, "site", "demo-data.js"), "utf8");

  assert.match(html, /A zero<br>needs <span class="hero-accent">proof\.<\/span>/);
  assert.match(html, /id="trusted-key"[^>]*value="7onFWukaRWsTkpWV\/EE89SuLw6tNc81YKJOIVCuBeaw="/);
  assert.ok(html.includes(demoKey.publicKey));
  assert.ok(demoData.includes(demoKey.publicKey));
  assert.match(html, /src="zeroproof-core\.js"/);
  assert.match(html, /src="demo-data\.js"/);
  assert.match(html, /src="app\.js"/);
  // No external assets. External links are allowed only to the project's own
  // GitHub repository and its production website.
  assert.doesNotMatch(html, /\bsrc\s*=\s*["']https?:\/\//i);
  assert.doesNotMatch(html, /fonts\.googleapis|cdn\./i);
  for (const match of html.matchAll(/\bhref\s*=\s*["'](https?:\/\/[^"']+)["']/gi)) {
    const url = match[1];
    assert.ok(
      url.startsWith("https://github.com/kakarot700/zeroproof") ||
        url.startsWith("https://zeroproof-1e4.pages.dev"),
      "unexpected external href: " + url
    );
  }
  assert.doesNotMatch(css, /@import|url\(\s*["']?https?:/i);
  assert.doesNotMatch(css, /fonts\.googleapis|cdn\./i);
  assert.match(app, /webcrypto|WebCrypto/i);
  assert.match(app, /"Ed25519"/);
  assert.ok(app.includes("0 new does not count."));
  assert.ok(app.includes("0 new, checked and empty."));
  assert.ok(app.includes('globalThis.ZeroProofCore'));

  for (const asset of [
    "index.html", "styles.css", "app.js", "zeroproof-core.js", "demo-data.js", "favicon.svg",
    "og.svg", "og.png", "404.html", "robots.txt", "sitemap.xml", "_headers"
  ]) {
    const info = await readFile(path.join(ROOT, "site", asset));
    assert.ok(info.length > 0, asset + " should not be empty");
  }
});
