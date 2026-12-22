import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import {
  COMPLETE_JOB,
  DEMO_KEY_PATH,
  INCOMPLETE_JOB,
  ROOT,
  firstLine,
  makeRealKey,
  readJsonFile,
  runCli,
  tempDir,
  writeText
} from "../test-utils/helpers.js";

test("CLI help, version and usage errors", async (t) => {
  const help = runCli(["--help"]);
  assert.equal(help.code, 0);
  assert.match(help.stdout, /Usage:/);
  assert.match(help.stdout, /Exit codes:/);

  const helpCommand = runCli(["run", "--help"]);
  assert.equal(helpCommand.code, 0);
  assert.match(helpCommand.stdout, /Usage:/);

  const version = runCli(["--version"]);
  assert.equal(version.code, 0);
  assert.equal(version.stdout.trim(), "zeroproof 0.1.0");

  const empty = runCli([]);
  assert.equal(empty.code, 1);
  assert.match(empty.stderr, /No command given/);

  const unknown = runCli(["frobnicate"]);
  assert.equal(unknown.code, 1);
  assert.match(unknown.stderr, /Unknown command: frobnicate/);

  const unknownFlag = runCli(["--nope"]);
  assert.equal(unknownFlag.code, 1);
  assert.match(unknownFlag.stderr, /Unknown option: --nope/);

  const missingOut = runCli(["keygen"]);
  assert.equal(missingOut.code, 1);
  assert.match(missingOut.stderr, /--out is required/);

  const extra = runCli(["keygen", "extra", "--out", "x.json"]);
  assert.equal(extra.code, 1);
  assert.match(extra.stderr, /needs exactly 0/);

  const missingKey = runCli(["run", "job.mjs"]);
  assert.equal(missingKey.code, 1);
  assert.match(missingKey.stderr, /--key is required/);

  const missingJob = runCli(["run", "--key", "k.json", "--out", "r.json"]);
  assert.equal(missingJob.code, 1);
  assert.match(missingJob.stderr, /needs exactly 1/);

  const unknownRunFlag = runCli(["run", "job.mjs", "--key", "k.json", "--out", "r.json", "--bogus"]);
  assert.equal(unknownRunFlag.code, 1);
  assert.match(unknownRunFlag.stderr, /Unknown option: --bogus/);

  const noVerifyFile = runCli(["verify"]);
  assert.equal(noVerifyFile.code, 1);
  assert.match(noVerifyFile.stderr, /needs exactly 1/);

  const noShowFile = runCli(["show"]);
  assert.equal(noShowFile.code, 1);
  assert.match(noShowFile.stderr, /needs exactly 1/);

  const dir = await tempDir(t);
  const missingVerify = runCli(["verify", path.join(dir, "missing.json")]);
  assert.equal(missingVerify.code, 1);
  assert.match(missingVerify.stderr, /Cannot read receipt/);

  const badJson = await writeText(path.join(dir, "bad.json"), "{not json");
  const badVerify = runCli(["verify", badJson]);
  assert.equal(badVerify.code, 1);
  assert.match(badVerify.stderr, /not valid JSON/);

  const badShow = runCli(["show", badJson]);
  assert.equal(badShow.code, 1);
  assert.match(badShow.stderr, /not valid JSON/);
});

test("CLI keygen writes a real key and refuses to overwrite it without --force", async (t) => {
  const dir = await tempDir(t);
  const keyPath = path.join(dir, "keys", "key.json");
  const generated = runCli(["keygen", "--out", keyPath]);
  assert.equal(generated.code, 0, generated.stderr);
  assert.match(generated.stdout, /Wrote key file:/);
  assert.match(generated.stdout, /Keep this file private/);
  assert.equal(generated.stderr, "");

  const key = await readJsonFile(keyPath);
  assert.equal(key.type, "zeroproof-key/0.1");
  assert.equal(key.algorithm, "Ed25519");
  assert.equal(key.demo, false);
  assert.equal("warning" in key, false);
  assert.match(key.publicKey, /^[A-Za-z0-9+/]{43}=$/);
  assert.ok(key.privateKey.length > 40);

  const again = runCli(["keygen", "--out", keyPath]);
  assert.equal(again.code, 1);
  assert.match(again.stderr, /already exists/);
  assert.equal((await readJsonFile(keyPath)).publicKey, key.publicKey);

  const forced = runCli(["keygen", "--out", keyPath, "--force"]);
  assert.equal(forced.code, 0, forced.stderr);
  const replaced = await readJsonFile(keyPath);
  assert.notEqual(replaced.publicKey, key.publicKey);
  assert.equal(replaced.demo, false);

  const demoPath = path.join(dir, "demo-key.json");
  const demo = runCli(["keygen", "--out=" + demoPath, "--demo"]);
  assert.equal(demo.code, 0, demo.stderr);
  assert.match(demo.stdout, /DEMO key file/);
  assert.match(demo.stderr, /DEMO KEY ONLY/);
  const demoKey = await readJsonFile(demoPath);
  assert.equal(demoKey.demo, true);
  assert.match(demoKey.warning, /DEMO KEY ONLY/);

  const badFlag = runCli(["keygen", "--out", path.join(dir, "x.json"), "--demo=yes"]);
  assert.equal(badFlag.code, 1);
  assert.match(badFlag.stderr, /does not take a value/);
});

test("CLI run signs a complete receipt and verify/show read it", async (t) => {
  const dir = await tempDir(t);
  const { keyPath, key } = await makeRealKey(dir);

  const evidencePath = path.join(dir, "evidence.bin");
  const evidenceText = "evidence bytes\n";
  await writeText(evidencePath, evidenceText);
  const evidenceHash = createHash("sha256").update(Buffer.from(evidenceText, "utf8")).digest("hex");

  const jobPath = await writeText(path.join(dir, "all-ok.mjs"), `
export default async function (r) {
  r.expect(["alpha", "beta"]);
  const h = await r.hashFile(process.env.ZP_EVIDENCE);
  r.ok("alpha", { count: 2, note: "two hits", evidenceHash: h });
  r.ok("beta", { count: 0 });
}
`);

  const result = runCli(
    ["run", "all-ok.mjs", "--key", "key.json", "--out", "out/receipt.json"],
    { cwd: dir, env: { ZP_EVIDENCE: evidencePath } }
  );
  assert.equal(result.code, 0, result.stderr);
  assert.equal(firstLine(result.stdout), "COMPLETE");
  assert.match(result.stdout, /checks: 2 of 2 expected checks ok/);
  assert.match(result.stdout, /missing: none/);
  assert.match(result.stdout, /failed: none/);
  assert.match(result.stdout, /receipt: /);
  assert.equal(result.stderr, "");

  const outPath = path.join(dir, "out", "receipt.json");
  assert.equal(existsSync(outPath), true);
  const receipt = await readJsonFile(outPath);
  assert.deepEqual(Object.keys(receipt), [
    "v", "job", "runId", "createdAt", "expected", "checks",
    "complete", "prev", "signature", "publicKey"
  ]);
  assert.equal(receipt.v, "zeroproof/0.1");
  assert.equal(receipt.job, "all-ok");
  assert.ok(receipt.runId.length > 10);
  assert.match(receipt.createdAt, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
  assert.ok(Number.isFinite(Date.parse(receipt.createdAt)));
  assert.deepEqual(receipt.expected, ["alpha", "beta"]);
  assert.deepEqual(receipt.checks, [
    { id: "alpha", status: "ok", count: 2, note: "two hits", evidenceHash },
    { id: "beta", status: "ok", count: 0, note: "", evidenceHash: null }
  ]);
  assert.equal(receipt.complete, true);
  assert.equal(receipt.prev, null);
  assert.equal(receipt.publicKey, key.publicKey);
  assert.match(receipt.signature, /^[A-Za-z0-9+/]{86}==$/);

  // A second run gets a different run id.
  const result2 = runCli(
    ["run", "all-ok.mjs", "--key", "key.json", "--out", "out/receipt2.json"],
    { cwd: dir, env: { ZP_EVIDENCE: evidencePath } }
  );
  assert.equal(result2.code, 0, result2.stderr);
  assert.notEqual((await readJsonFile(path.join(dir, "out", "receipt2.json"))).runId, receipt.runId);

  const verifyPinned = runCli(["verify", outPath, "--pub", keyPath]);
  assert.equal(verifyPinned.code, 0, verifyPinned.stderr);
  assert.equal(firstLine(verifyPinned.stdout), "COMPLETE");
  assert.match(verifyPinned.stdout, /signature: valid \(trusted key\)/);
  assert.match(verifyPinned.stdout, /trust: pinned to the --pub key/);
  assert.match(verifyPinned.stdout, /chain: ok - no previous receipt/);
  assert.match(verifyPinned.stdout, /checks: 2 of 2 expected checks ok/);
  assert.match(verifyPinned.stdout, /missing: none/);
  assert.match(verifyPinned.stdout, /failed: none/);
  assert.match(verifyPinned.stdout, /skipped: none/);
  assert.equal(verifyPinned.stderr, "");

  const verifyUnpinned = runCli(["verify", outPath]);
  assert.equal(verifyUnpinned.code, 0, verifyUnpinned.stderr);
  assert.equal(firstLine(verifyUnpinned.stdout), "COMPLETE");
  assert.match(verifyUnpinned.stdout, /signature: valid \(self-signed key, NOT PINNED\)/);
  assert.match(verifyUnpinned.stdout, /trust: NOT PINNED - used publicKey from the receipt/);

  const show = runCli(["show", outPath]);
  assert.equal(show.code, 0, show.stderr);
  assert.match(show.stdout, /^ZeroProof receipt zeroproof\/0\.1/);
  assert.match(show.stdout, /job: all-ok/);
  assert.match(show.stdout, /complete: yes/);
  assert.match(show.stdout, /expected \(2\): alpha, beta/);
  assert.match(show.stdout, /ok\s+alpha\s+count=2\s+two hits/);
  assert.match(show.stdout, /missing: none/);
  assert.match(show.stdout, /Signature not checked/);
});

test("CLI run exits 2 for missing, failed and skipped checks and verify explains why", async (t) => {
  const dir = await tempDir(t);
  const { keyPath } = await makeRealKey(dir);
  await writeText(path.join(dir, "incomplete.mjs"), INCOMPLETE_JOB);

  const result = runCli(
    ["run", "incomplete.mjs", "--key", "key.json", "--out", "incomplete.json"],
    { cwd: dir }
  );
  assert.equal(result.code, 2, result.stderr);
  assert.equal(firstLine(result.stdout), "INCOMPLETE");
  assert.match(result.stdout, /missing: gamma/);
  assert.match(result.stdout, /failed: beta/);
  assert.match(result.stdout, /checks: 1 of 3 expected checks ok/);

  const receipt = await readJsonFile(path.join(dir, "incomplete.json"));
  assert.equal(receipt.job, "incomplete");
  assert.equal(receipt.complete, false);
  assert.deepEqual(receipt.expected, ["alpha", "beta", "gamma"]);
  assert.deepEqual(receipt.checks.map((check) => check.id), ["alpha", "beta"]);

  const verify = runCli(["verify", path.join(dir, "incomplete.json"), "--pub", keyPath]);
  assert.equal(verify.code, 2, verify.stderr);
  assert.equal(firstLine(verify.stdout), "INCOMPLETE");
  assert.match(verify.stdout, /signature: valid \(trusted key\)/);
  assert.match(verify.stdout, /checks: 1 of 3 expected checks ok/);
  assert.match(verify.stdout, /missing: gamma/);
  assert.match(verify.stdout, /failed: beta/);
  assert.match(verify.stdout, /skipped: none/);
  assert.doesNotMatch(verify.stdout, /^issues:/m);

  const show = runCli(["show", path.join(dir, "incomplete.json")]);
  assert.equal(show.code, 0, show.stderr);
  assert.match(show.stdout, /complete: no/);
  assert.match(show.stdout, /missing: gamma/);
  assert.match(show.stdout, /failed: beta/);
  assert.match(show.stdout, /failed\s+beta\s+count=-/);

  await writeText(path.join(dir, "skipped.mjs"), `
export default function (r) {
  r.expect("alpha", "beta");
  r.skipped("alpha", { note: "source disabled" });
  r.ok("beta", { count: 3, note: "three hits" });
}
`);
  const skipped = runCli(["run", "skipped.mjs", "--key", "key.json", "--out", "skipped.json"], { cwd: dir });
  assert.equal(skipped.code, 2, skipped.stderr);
  assert.match(skipped.stdout, /^INCOMPLETE$/m);
  assert.match(skipped.stdout, /skipped: alpha/);
  assert.match(skipped.stdout, /missing: none/);
  assert.match(skipped.stdout, /failed: none/);

  const skippedVerify = runCli(["verify", path.join(dir, "skipped.json"), "--pub", keyPath]);
  assert.equal(skippedVerify.code, 2, skippedVerify.stderr);
  assert.equal(firstLine(skippedVerify.stdout), "INCOMPLETE");
  assert.match(skippedVerify.stdout, /signature: valid \(trusted key\)/);
  assert.match(skippedVerify.stdout, /skipped: alpha/);
  assert.match(skippedVerify.stdout, /missing: none/);
  assert.match(skippedVerify.stdout, /failed: none/);

  const skippedReceipt = await readJsonFile(path.join(dir, "skipped.json"));
  assert.equal(skippedReceipt.complete, false);
  assert.equal(skippedReceipt.checks[0].status, "skipped");
});

test("CLI run exits 1 and writes no receipt when job code is wrong", async (t) => {
  const dir = await tempDir(t);
  await makeRealKey(dir);

  const cases = [
    {
      name: "reports before expect",
      source: `export default function (r) { r.ok("alpha"); }`,
      pattern: /Job failed: Declare expected checks/
    },
    {
      name: "expect after report",
      source: `export default function (r) { r.expect("alpha"); r.ok("alpha"); r.expect("beta"); }`,
      pattern: /Job failed: Declare all expected checks/
    },
    {
      name: "unknown check",
      source: `export default function (r) { r.expect("alpha"); r.ok("beta"); }`,
      pattern: /Job failed: Check id was not declared/
    },
    {
      name: "duplicate report",
      source: `export default function (r) { r.expect("alpha"); r.ok("alpha"); r.failed("alpha"); }`,
      pattern: /Job failed: Check already reported/
    },
    {
      name: "no expected checks",
      source: `export default function () {}`,
      pattern: /Job declared no expected checks/
    },
    {
      name: "empty expect",
      source: `export default function (r) { r.expect(); }`,
      pattern: /Job failed: expect\(\) needs at least one/
    },
    {
      name: "throws",
      source: `export default function () { throw new Error("boom"); }`,
      pattern: /Job failed: boom/
    },
    {
      name: "no default function",
      source: `export const nope = 1;`,
      pattern: /must default-export a function/
    },
    {
      name: "bad import",
      source: `import "./does-not-exist.mjs"; export default function () {}`,
      pattern: /Cannot load job module/
    }
  ];

  for (let i = 0; i < cases.length; i += 1) {
    const testCase = cases[i];
    const jobName = "bad-" + i + ".mjs";
    const outName = "bad-" + i + ".json";
    await writeText(path.join(dir, jobName), testCase.source);
    const result = runCli(["run", jobName, "--key", "key.json", "--out", outName], { cwd: dir });
    assert.equal(result.code, 1, testCase.name + ": expected exit 1, got " + result.code + " / " + result.stderr);
    assert.match(result.stderr, testCase.pattern, testCase.name);
    assert.equal(existsSync(path.join(dir, outName)), false, testCase.name + ": no receipt should be written");
    assert.equal(result.stdout, "", testCase.name + ": no success output");
  }
});

test("CLI run with a demo key warns and a missing key or job exits 1", async (t) => {
  const dir = await tempDir(t);
  await writeText(path.join(dir, "ok.mjs"), COMPLETE_JOB);

  const withDemo = runCli(
    ["run", path.join(dir, "ok.mjs"), "--key", DEMO_KEY_PATH, "--out", path.join(dir, "demo-receipt.json")]
  );
  assert.equal(withDemo.code, 0, withDemo.stderr);
  assert.match(withDemo.stderr, /DEMO KEY ONLY/);
  assert.equal(firstLine(withDemo.stdout), "COMPLETE");

  const missingKey = runCli(
    ["run", path.join(dir, "ok.mjs"), "--key", path.join(dir, "nope.json"), "--out", path.join(dir, "x.json")]
  );
  assert.equal(missingKey.code, 1);
  assert.match(missingKey.stderr, /Cannot read key file/);
  assert.equal(existsSync(path.join(dir, "x.json")), false);

  const missingJob = runCli(
    ["run", path.join(dir, "nope.mjs"), "--key", DEMO_KEY_PATH, "--out", path.join(dir, "y.json")]
  );
  assert.equal(missingJob.code, 1);
  assert.match(missingJob.stderr, /Cannot load job module/);
  assert.equal(existsSync(path.join(dir, "y.json")), false);

  // Package metadata promises Node 24, zero dependencies and a usable bin.
  const pkg = JSON.parse(await readFile(path.join(ROOT, "package.json"), "utf8"));
  assert.equal(pkg.name, "zeroproof");
  assert.equal(pkg.version, "0.1.0");
  assert.equal(pkg.type, "module");
  assert.equal(pkg.license, "MIT");
  assert.equal(pkg.bin.zeroproof, "bin/zeroproof.js");
  assert.equal(pkg.dependencies, undefined);
  assert.match(pkg.engines.node, />=24/);
});
