import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { mkdir, readFile, readdir, stat } from "node:fs/promises";
import path from "node:path";
import {
  MAX_CHECKS,
  MAX_KEY_FILE_BYTES,
  MAX_RECEIPT_BYTES,
  ZeroProofError,
  buildSignedReceipt,
  canonicalizeReceipt,
  createRecorder,
  signCanonical,
  validateKeyFile,
  verifyReceipt
} from "../src/index.js";
import {
  COMPLETE_JOB,
  DEMO_KEY_PATH,
  DEMO_RECEIPTS_DIR,
  firstLine,
  makeRealKey,
  readJsonFile,
  runCli,
  tempDir,
  writeJson,
  writeText
} from "../test-utils/helpers.js";

function tempFileNames(entries) {
  return entries.filter((name) => name.includes(".tmp-"));
}

async function makeCompleteJunkReceipt(dir, key) {
  const ids = Array.from({ length: MAX_CHECKS + 1 }, (_, index) => "check-" + index);
  const checks = ids.map((id) => ({
    id,
    status: "ok",
    count: 0,
    note: "zero",
    evidenceHash: null
  }));
  // buildSignedReceipt() refuses a receipt over the limit, so sign the
  // over-limit body directly to test the verifier's limit enforcement.
  const unsigned = {
    v: "zeroproof/0.1",
    job: "over-limit",
    runId: "over-limit-run",
    createdAt: "2026-12-22T00:00:00.000Z",
    expected: ids,
    checks,
    complete: true,
    prev: null,
    publicKey: key.publicKey
  };
  const receipt = {
    ...unsigned,
    signature: signCanonical(canonicalizeReceipt(unsigned), key.privateKey)
  };
  const receiptPath = path.join(dir, "over-limit.json");
  await writeJson(receiptPath, receipt);
  return { receipt, receiptPath };
}

test("CLI help and version describe the limits and stay stable", () => {
  const help = runCli(["--help"]);
  assert.equal(help.code, 0, help.stderr);
  assert.equal(help.stderr, "");
  assert.match(help.stdout, /^ZeroProof 0\.1\.0 - signed proof that checks really ran$/m);
  assert.match(help.stdout, /Limits:/);
  assert.match(help.stdout, /Receipt files up to 1 MiB\. Key files up to 16 KiB\. At most 1000 checks\./);
  assert.match(help.stdout, /version other than zeroproof\/0\.1 is an input error \(exit 1\)/);
  assert.match(help.stdout, /0  success; for run and verify, complete and valid/);
  assert.match(help.stdout, /2  run or verify: not complete, or not valid/);
  assert.match(help.stdout, /1  usage, input or internal error/);

  for (const args of [["--help"], ["verify", "--help"], ["run", "-h"]]) {
    const result = runCli(args);
    assert.equal(result.code, 0, args.join(" ") + ": " + result.stderr);
    assert.match(result.stdout, /Commands:/);
  }

  const version = runCli(["--version"]);
  assert.equal(version.code, 0, version.stderr);
  assert.equal(version.stderr, "");
  assert.equal(firstLine(version.stdout), "zeroproof 0.1.0");
  assert.equal(version.stdout, "zeroproof 0.1.0\n");
});

test("CLI rejects bad input with exit 1 and clear errors", async (t) => {
  const dir = await tempDir(t);
  const { keyPath, key: keyData } = await makeRealKey(dir);
  await writeText(path.join(dir, "complete.mjs"), COMPLETE_JOB);
  await writeText(path.join(dir, "bad.json"), "{ nope");
  await writeText(path.join(dir, "bad-key.json"), "not json");
  await writeJson(path.join(dir, "wrong-key.json"), { type: "nope" });
  const publicOnly = { ...keyData };
  delete publicOnly.privateKey;
  await writeJson(path.join(dir, "public-only.json"), publicOnly);

  const badJson = runCli(["verify", "bad.json"], { cwd: dir });
  assert.equal(badJson.code, 1);
  assert.equal(badJson.stdout, "");
  assert.match(badJson.stderr, /error: receipt is not valid JSON: .*bad\.json:/);

  const badShow = runCli(["show", "bad.json"], { cwd: dir });
  assert.equal(badShow.code, 1);
  assert.equal(badShow.stdout, "");
  assert.match(badShow.stderr, /receipt is not valid JSON/);

  const missing = runCli(["verify", "missing.json"], { cwd: dir });
  assert.equal(missing.code, 1);
  assert.equal(missing.stdout, "");
  assert.match(missing.stderr, /error: Cannot read receipt .*missing\.json:/);

  const demoB = path.join(DEMO_RECEIPTS_DIR, "b-all-ok.json");
  const badKeyJson = runCli(["verify", demoB, "--pub", "bad-key.json"], { cwd: dir });
  assert.equal(badKeyJson.code, 1);
  assert.equal(badKeyJson.stdout, "");
  assert.match(badKeyJson.stderr, /Key file is not valid JSON: .*bad-key\.json:/);

  const wrongKey = runCli(["verify", demoB, "--pub", "wrong-key.json"], { cwd: dir });
  assert.equal(wrongKey.code, 1);
  assert.equal(wrongKey.stdout, "");
  assert.match(wrongKey.stderr, /wrong-key\.json type must be "zeroproof-key\/0\.1"/);

  const missingPrivate = runCli(
    ["run", "complete.mjs", "--key", "public-only.json", "--out", "no-receipt.json"],
    { cwd: dir }
  );
  assert.equal(missingPrivate.code, 1);
  assert.equal(missingPrivate.stdout, "");
  assert.match(missingPrivate.stderr, /has no privateKey/);
  assert.equal(existsSync(path.join(dir, "no-receipt.json")), false);

  // A valid key that simply does not match the receipt is a verification
  // failure (exit 2), not an input error.
  const mismatched = runCli(["verify", demoB, "--pub", keyPath], { cwd: dir });
  assert.equal(mismatched.code, 2, mismatched.stderr);
  assert.equal(firstLine(mismatched.stdout), "INCOMPLETE");
  assert.match(mismatched.stdout, /signature was signed by a different key|signed by a different key than the trusted key/);
  assert.doesNotMatch(mismatched.stdout, /^COMPLETE$/m);
  assert.equal(mismatched.stderr, "");

  const unknown = runCli(["nope"], { cwd: dir });
  assert.equal(unknown.code, 1);
  assert.match(unknown.stderr, /Unknown command: nope/);
  assert.match(unknown.stderr, /Run 'zeroproof --help' for usage\./);

  const missingValue = runCli(["run", "complete.mjs", "--key"], { cwd: dir });
  assert.equal(missingValue.code, 1);
  assert.match(missingValue.stderr, /--key needs a value/);
});

test("receipt and key file size limits are enforced", async (t) => {
  const dir = await tempDir(t);
  const { keyPath } = await makeRealKey(dir);
  await writeText(path.join(dir, "complete.mjs"), COMPLETE_JOB);
  const largeReceiptPath = path.join(dir, "large-receipt.json");
  await writeText(largeReceiptPath, " ".repeat(MAX_RECEIPT_BYTES + 1));
  assert.equal((await stat(largeReceiptPath)).size, MAX_RECEIPT_BYTES + 1);

  for (const args of [["verify", "large-receipt.json"], ["show", "large-receipt.json"]]) {
    const result = runCli(args, { cwd: dir });
    assert.equal(result.code, 1, args.join(" ") + ": " + result.stderr);
    assert.equal(result.stdout, "");
    assert.match(result.stderr, /receipt is too large: .*large-receipt\.json is 1048577 bytes \(limit 1048576 bytes\)/);
  }

  const runPrev = runCli(
    ["run", "complete.mjs", "--key", "key.json", "--out", "from-large.json", "--prev", "large-receipt.json"],
    { cwd: dir }
  );
  assert.equal(runPrev.code, 1, runPrev.stderr);
  assert.equal(runPrev.stdout, "");
  assert.match(runPrev.stderr, /previous receipt is too large: .*1048577 bytes \(limit 1048576 bytes\)/);
  assert.equal(existsSync(path.join(dir, "from-large.json")), false);

  const bigKeyText = (await readFile(DEMO_KEY_PATH, "utf8")) + " ".repeat(MAX_KEY_FILE_BYTES);
  await writeText(path.join(dir, "big-key.json"), bigKeyText);
  assert.ok((await stat(path.join(dir, "big-key.json"))).size > MAX_KEY_FILE_BYTES);

  const demoB = path.join(DEMO_RECEIPTS_DIR, "b-all-ok.json");
  const verifyBigKey = runCli(["verify", demoB, "--pub", "big-key.json"], { cwd: dir });
  assert.equal(verifyBigKey.code, 1, verifyBigKey.stderr);
  assert.equal(verifyBigKey.stdout, "");
  assert.match(verifyBigKey.stderr, /Key file is too large: .*big-key\.json is \d+ bytes \(limit 16384 bytes\)/);

  const runBigKey = runCli(
    ["run", "complete.mjs", "--key", "big-key.json", "--out", "from-big-key.json"],
    { cwd: dir }
  );
  assert.equal(runBigKey.code, 1, runBigKey.stderr);
  assert.equal(runBigKey.stdout, "");
  assert.match(runBigKey.stderr, /Key file is too large/);
  assert.equal(existsSync(path.join(dir, "from-big-key.json")), false);

  // Files exactly at the receipt limit pass the size check (and then fail as
  // bad JSON when they are not JSON).
  const exactPath = path.join(dir, "exact-receipt.json");
  await writeText(exactPath, " ".repeat(MAX_RECEIPT_BYTES));
  const exact = runCli(["verify", "exact-receipt.json"], { cwd: dir });
  assert.equal(exact.code, 1);
  assert.match(exact.stderr, /receipt is not valid JSON/);
  assert.doesNotMatch(exact.stderr, /too large/);
});

test("more than 1000 checks cannot be complete, while 1000 checks still work", async (t) => {
  const dir = await tempDir(t);
  const { keyPath, key: keyData } = await makeRealKey(dir);
  const key = validateKeyFile(keyData);

  const { receipt, receiptPath } = await makeCompleteJunkReceipt(dir, key);
  assert.equal(receipt.complete, true);

  const report = await verifyReceipt(receipt, { publicKey: key.publicKey });
  assert.equal(report.valid, false);
  assert.equal(report.ok, false);
  assert.equal(report.verdict, "INCOMPLETE");
  assert.ok(report.analysis.formatErrors.includes("expected must contain at most 1000 check ids"));
  assert.ok(report.analysis.formatErrors.includes("checks must contain at most 1000 entries"));
  assert.ok(report.issues.some((issue) => issue.includes("at most 1000")));

  const viaCli = runCli(["verify", receiptPath, "--pub", keyPath]);
  assert.equal(viaCli.code, 2, viaCli.stderr);
  assert.equal(firstLine(viaCli.stdout), "INCOMPLETE");
  assert.doesNotMatch(viaCli.stdout, /^COMPLETE$/m);
  assert.match(viaCli.stdout, /at most 1000 check ids/);
  assert.match(viaCli.stdout, /at most 1000 entries/);
  assert.equal(viaCli.stderr, "");

  // Exactly at the limit: valid and complete.
  const ids = Array.from({ length: MAX_CHECKS }, (_, index) => "ok-" + index);
  const atLimit = buildSignedReceipt({
    job: "at-limit",
    runId: "at-limit-run",
    createdAt: "2026-12-22T00:00:00.000Z",
    expected: ids,
    checks: ids.map((id) => ({ id, status: "ok", count: 0, note: "", evidenceHash: null })),
    prev: null,
    privateKey: key.privateKey,
    publicKey: key.publicKey
  });
  const atLimitReport = await verifyReceipt(atLimit, { publicKey: key.publicKey });
  assert.equal(atLimitReport.verdict, "COMPLETE");
  assert.equal(atLimitReport.ok, true);
  assert.equal(atLimitReport.analysis.formatErrors.length, 0);
  assert.equal(atLimitReport.analysis.okCount, MAX_CHECKS);

  // The recorder refuses to declare more than the limit.
  const recorder = createRecorder();
  assert.throws(
    () => recorder.expect(Array.from({ length: MAX_CHECKS + 1 }, (_, index) => "over-" + index)),
    (error) => error instanceof ZeroProofError && /at most 1000 expected checks/.test(error.message)
  );

  await writeText(
    path.join(dir, "limit-job.mjs"),
    `export default async function (recorder) {
  const ids = Array.from({ length: ${MAX_CHECKS + 1} }, (_, index) => "check-" + index);
  recorder.expect(ids);
  for (const id of ids) recorder.ok(id, { count: 0 });
}
`
  );
  const jobResult = runCli(
    ["run", "limit-job.mjs", "--key", "key.json", "--out", "limit-receipt.json"],
    { cwd: dir }
  );
  assert.equal(jobResult.code, 1, jobResult.stderr);
  assert.match(jobResult.stderr, /Job failed: A job may declare at most 1000 expected checks/);
  assert.doesNotMatch(jobResult.stdout, /^COMPLETE$/m);
  assert.equal(existsSync(path.join(dir, "limit-receipt.json")), false);
});

test("an explicit unsupported receipt version is a CLI input error (exit 1)", async (t) => {
  const dir = await tempDir(t);
  const { keyPath } = await makeRealKey(dir);
  await writeText(path.join(dir, "complete.mjs"), COMPLETE_JOB);

  const demoB = await readJsonFile(path.join(DEMO_RECEIPTS_DIR, "b-all-ok.json"));
  const unsupported = { ...demoB, v: "zeroproof/0.2" };
  await writeJson(path.join(dir, "unsupported.json"), unsupported);

  const verify = runCli(["verify", "unsupported.json"], { cwd: dir });
  assert.equal(verify.code, 1, verify.stderr);
  assert.equal(verify.stdout, "");
  assert.match(
    verify.stderr,
    /Unsupported receipt version in receipt .*unsupported\.json: "zeroproof\/0\.2"\. This CLI supports "zeroproof\/0\.1"\./
  );

  const show = runCli(["show", "unsupported.json"], { cwd: dir });
  assert.equal(show.code, 1, show.stderr);
  assert.equal(show.stdout, "");
  assert.match(show.stderr, /Unsupported receipt version in receipt/);

  const runPrev = runCli(
    ["run", "complete.mjs", "--key", "key.json", "--out", "new-receipt.json", "--prev", "unsupported.json"],
    { cwd: dir }
  );
  assert.equal(runPrev.code, 1, runPrev.stderr);
  assert.equal(runPrev.stdout, "");
  assert.match(runPrev.stderr, /Unsupported receipt version in previous receipt .*unsupported\.json: "zeroproof\/0\.2"/);
  assert.equal(existsSync(path.join(dir, "new-receipt.json")), false);

  const verifyPrev = runCli(
    ["verify", path.join(DEMO_RECEIPTS_DIR, "b-all-ok.json"), "--pub", DEMO_KEY_PATH, "--prev", "unsupported.json"],
    { cwd: dir }
  );
  assert.equal(verifyPrev.code, 1, verifyPrev.stderr);
  assert.equal(verifyPrev.stdout, "");
  assert.match(verifyPrev.stderr, /Unsupported receipt version in previous receipt/);

  // The library still reports a format error and never COMPLETE.
  const demoKey = validateKeyFile(await readJsonFile(DEMO_KEY_PATH));
  const libraryReport = await verifyReceipt(unsupported, { publicKey: demoKey.publicKey });
  assert.equal(libraryReport.verdict, "INCOMPLETE");
  assert.equal(libraryReport.valid, false);
  assert.ok(libraryReport.analysis.formatErrors.some((error) => /v must be "zeroproof\/0\.1"/.test(error)));

  // A numeric or missing v is not an explicit unsupported version string:
  // verify reports it as INCOMPLETE (exit 2), not as an input error.
  await writeJson(path.join(dir, "v-missing.json"), { ...demoB, v: 2 });
  const nonString = runCli(["verify", "v-missing.json"], { cwd: dir });
  assert.equal(nonString.code, 2, nonString.stderr);
  assert.equal(firstLine(nonString.stdout), "INCOMPLETE");
  void keyPath;
});

test("keys and receipts are written atomically, keys use mode 0600 and no temp files remain", async (t) => {
  const dir = await tempDir(t);
  const nested = path.join(dir, "nested");
  const firstPath = path.join(nested, "key.json");

  const first = runCli(["keygen", "--out", firstPath]);
  assert.equal(first.code, 0, first.stderr);
  assert.equal(first.stderr, "");
  assert.match(first.stdout, /Wrote key file:/);
  const firstKey = await readJsonFile(firstPath);
  if (process.platform !== "win32") {
    assert.equal((await stat(firstPath)).mode & 0o777, 0o600);
  }
  assert.deepEqual(await readdir(nested), ["key.json"]);

  const refused = runCli(["keygen", "--out", firstPath]);
  assert.equal(refused.code, 1);
  assert.match(refused.stderr, /Key file already exists: .*key\.json \(use --force to overwrite it\)/);
  assert.deepEqual(await readJsonFile(firstPath), firstKey);
  assert.deepEqual(await readdir(nested), ["key.json"]);

  const forced = runCli(["keygen", "--out", firstPath, "--force"]);
  assert.equal(forced.code, 0, forced.stderr);
  const secondKey = await readJsonFile(firstPath);
  assert.notEqual(secondKey.publicKey, firstKey.publicKey);
  if (process.platform !== "win32") {
    assert.equal((await stat(firstPath)).mode & 0o777, 0o600);
  }
  assert.deepEqual(await readdir(nested), ["key.json"]);

  // A failed key write (target is a directory) removes its temp file.
  const asDirectory = path.join(dir, "key-target");
  await mkdir(asDirectory);
  const failedKey = runCli(["keygen", "--out", asDirectory, "--force"]);
  assert.equal(failedKey.code, 1, failedKey.stderr);
  assert.equal(failedKey.stdout, "");
  assert.match(failedKey.stderr, /Cannot write key file/);
  assert.deepEqual(tempFileNames(await readdir(dir)), []);
  assert.equal(existsSync(asDirectory), true);

  // A failed receipt write (target is a directory) removes its temp file and
  // prints no COMPLETE line.
  await writeText(path.join(dir, "complete.mjs"), COMPLETE_JOB);
  const outAsDirectory = path.join(dir, "receipt-target");
  await mkdir(outAsDirectory);
  const failedReceipt = runCli(
    ["run", "complete.mjs", "--key", firstPath, "--out", outAsDirectory],
    { cwd: dir }
  );
  assert.equal(failedReceipt.code, 1, failedReceipt.stderr);
  assert.equal(failedReceipt.stdout, "");
  assert.match(failedReceipt.stderr, /Cannot write receipt .*receipt-target:/);
  assert.deepEqual(tempFileNames(await readdir(dir)), []);

  // A successful receipt write leaves no temp file and is valid JSON.
  const receiptPath = path.join(dir, "receipt.json");
  const goodRun = runCli(["run", "complete.mjs", "--key", firstPath, "--out", receiptPath], { cwd: dir });
  assert.equal(goodRun.code, 0, goodRun.stderr);
  assert.equal(firstLine(goodRun.stdout), "COMPLETE");
  assert.deepEqual(tempFileNames(await readdir(dir)), []);
  const receipt = await readJsonFile(receiptPath);
  assert.equal(receipt.complete, true);
  assert.equal(receipt.checks.length, 2);
});

test("private key values are never printed, including in errors", async (t) => {
  const dir = await tempDir(t);
  const { keyPath, key: keyData } = await makeRealKey(dir);
  const demoKey = await readJsonFile(DEMO_KEY_PATH);
  await writeText(path.join(dir, "complete.mjs"), COMPLETE_JOB);
  const demoB = path.join(DEMO_RECEIPTS_DIR, "b-all-ok.json");
  const outAsDirectory = path.join(dir, "out-as-dir");
  await mkdir(outAsDirectory);

  const outputs = [];
  outputs.push(runCli(["keygen", "--out", path.join(dir, "second-key.json")]));
  outputs.push(runCli(["keygen", "--out", path.join(dir, "demo.json"), "--demo"]));
  outputs.push(runCli(["run", "complete.mjs", "--key", keyPath, "--out", path.join(dir, "receipt.json")], { cwd: dir }));
  outputs.push(runCli(["verify", path.join(dir, "receipt.json"), "--pub", keyPath]));
  outputs.push(runCli(["verify", path.join(dir, "receipt.json")]));
  outputs.push(runCli(["show", path.join(dir, "receipt.json")]));
  outputs.push(runCli(["verify", demoB, "--pub", DEMO_KEY_PATH]));
  outputs.push(runCli(["run", "complete.mjs", "--key", keyPath, "--out", outAsDirectory], { cwd: dir }));
  outputs.push(runCli(["verify", demoB, "--pub", path.join(dir, "missing-key.json")]));

  assert.ok(outputs.some((result) => result.code === 0));
  assert.ok(outputs.some((result) => result.code === 1));
  const secrets = [keyData.privateKey, demoKey.privateKey];
  for (const result of outputs) {
    const combined = result.stdout + "\n" + result.stderr;
    assert.ok(combined.length > 0);
    for (const secret of secrets) {
      assert.equal(combined.includes(secret), false, "a private key value was printed");
    }
  }
  // The normal keygen output never mentions the privateKey field at all.
  assert.equal(outputs[0].stdout.includes("privateKey"), false);
  assert.equal(outputs[0].stderr.includes("privateKey"), false);
});

test("a receipt that fails verification never prints COMPLETE", async (t) => {
  const dir = await tempDir(t);
  const { keyPath, key: keyData } = await makeRealKey(dir);
  const key = validateKeyFile(keyData);
  const valid = buildSignedReceipt({
    job: "verify-failure",
    runId: "verify-failure-run",
    createdAt: "2026-12-22T00:00:00.000Z",
    expected: ["a", "b"],
    checks: [
      { id: "a", status: "ok", count: 0, note: "zero", evidenceHash: null },
      { id: "b", status: "ok", count: 0, note: "zero", evidenceHash: null }
    ],
    prev: null,
    privateKey: key.privateKey,
    publicKey: key.publicKey
  });

  const tampered = structuredClone(valid);
  tampered.checks[0].count = 99;
  const tamperedPath = path.join(dir, "tampered.json");
  await writeJson(tamperedPath, tampered);

  const result = runCli(["verify", tamperedPath, "--pub", keyPath]);
  assert.equal(result.code, 2, result.stderr);
  assert.equal(firstLine(result.stdout), "INCOMPLETE");
  assert.match(result.stdout, /signature: INVALID - the signature does not match the receipt bytes/);
  assert.doesNotMatch(result.stdout, /^COMPLETE$/m);
  assert.equal(result.stderr, "");

  const wrongKey = await makeRealKey(dir, "wrong-key.json");
  const wrong = runCli(["verify", tamperedPath, "--pub", wrongKey.keyPath]);
  assert.equal(wrong.code, 2, wrong.stderr);
  assert.equal(firstLine(wrong.stdout), "INCOMPLETE");
  assert.doesNotMatch(wrong.stdout, /^COMPLETE$/m);
});
