import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import path from "node:path";
import {
  DEMO_WARNING,
  ZeroProofError,
  createRecorder,
  generateKeyFile,
  hashFile,
  hashText,
  loadKeyFile,
  validateKeyFile,
  writeKeyFile
} from "../src/index.js";
import { readJsonFile, tempDir, writeText } from "../test-utils/helpers.js";

test("Ed25519 key files carry both keys and a clear demo marking", () => {
  const first = generateKeyFile();
  const second = generateKeyFile();

  assert.equal(first.type, "zeroproof-key/0.1");
  assert.equal(first.algorithm, "Ed25519");
  assert.equal(first.demo, false);
  assert.equal("warning" in first, false);
  assert.match(first.publicKey, /^[A-Za-z0-9+/]{43}=$/);
  assert.notEqual(first.publicKey, second.publicKey);
  assert.notEqual(first.privateKey, second.privateKey);

  const parsed = validateKeyFile(first);
  assert.equal(parsed.publicKey, first.publicKey);
  assert.equal(parsed.demo, false);
  assert.equal(parsed.warning, null);
  assert.equal(parsed.privateKey.asymmetricKeyType, "ed25519");
  assert.equal(parsed.publicKeyObject.asymmetricKeyType, "ed25519");

  const publicOnly = validateKeyFile({ ...first, privateKey: undefined });
  assert.equal(publicOnly.privateKey, null);
  assert.throws(
    () => validateKeyFile({ ...first, privateKey: undefined }, { requirePrivate: true }),
    /no privateKey/
  );

  assert.throws(
    () => validateKeyFile({ ...first, publicKey: second.publicKey }),
    /does not match its publicKey/
  );
  assert.throws(() => validateKeyFile({ ...first, type: "other" }), /type must be/);
  assert.throws(() => validateKeyFile({ ...first, algorithm: "RSA" }), /algorithm must be/);
  assert.throws(() => validateKeyFile({ ...first, demo: "no" }), /boolean demo field/);
  assert.throws(() => validateKeyFile({ ...first, publicKey: "abc" }), /publicKey must be standard base64/);
  assert.throws(() => validateKeyFile([first]), /must be a JSON object/);

  const demo = generateKeyFile({ demo: true });
  assert.equal(demo.demo, true);
  assert.equal(demo.warning, DEMO_WARNING);
  assert.match(demo.warning, /DEMO KEY ONLY/);
  const parsedDemo = validateKeyFile(demo);
  assert.equal(parsedDemo.demo, true);
  assert.equal(parsedDemo.warning, DEMO_WARNING);
});

test("key files are written with parent folders and are not overwritten by accident", async (t) => {
  const dir = await tempDir(t);
  const keyPath = path.join(dir, "nested", "key.json");
  const first = generateKeyFile();
  const resolved = await writeKeyFile(keyPath, first);
  assert.equal(resolved, keyPath);
  assert.deepEqual(await readJsonFile(keyPath), first);

  const loaded = await loadKeyFile(keyPath, { requirePrivate: true });
  assert.equal(loaded.publicKey, first.publicKey);
  assert.equal(loaded.privateKey.asymmetricKeyType, "ed25519");

  const second = generateKeyFile();
  await assert.rejects(() => writeKeyFile(keyPath, second), /already exists/);
  assert.equal((await readJsonFile(keyPath)).publicKey, first.publicKey);

  await writeKeyFile(keyPath, second, { force: true });
  assert.equal((await loadKeyFile(keyPath)).publicKey, second.publicKey);

  await assert.rejects(() => loadKeyFile(path.join(dir, "missing.json")), /Cannot read key file/);
  const badPath = await writeText(path.join(dir, "bad.json"), "{not json");
  await assert.rejects(() => loadKeyFile(badPath), /not valid JSON/);
});

test("hashText and hashFile return lowercase SHA-256 hex", async (t) => {
  const dir = await tempDir(t);
  const filePath = path.join(dir, "evidence.bin");
  const bytes = "evidence line\nsecond line\n";
  await writeText(filePath, bytes);

  const expectedText = createHash("sha256").update("abc", "utf8").digest("hex");
  assert.equal(hashText("abc"), expectedText);
  assert.match(hashText("abc"), /^[0-9a-f]{64}$/);

  const expectedFile = createHash("sha256").update(Buffer.from(bytes, "utf8")).digest("hex");
  assert.equal(await hashFile(filePath), expectedFile);
  assert.equal(await hashFile(new URL("file://" + filePath)), expectedFile);
  await assert.rejects(() => hashFile(123), /needs a file path/);
  assert.throws(() => hashText(123), /needs a string/);
});

test("the recorder accepts expected checks and one report for each", async (t) => {
  const dir = await tempDir(t);
  const evidencePath = path.join(dir, "evidence.txt");
  await writeText(evidencePath, "proof");
  const evidenceHash = createHash("sha256").update("proof", "utf8").digest("hex");

  const recorder = createRecorder();
  assert.equal(recorder.expect(["alpha", "beta"]).expect("gamma"), recorder);
  assert.equal(recorder.snapshot().expected.length, 3);

  assert.equal(recorder.ok("alpha", { count: 0, note: "empty", evidenceHash: await recorder.hashFile(evidencePath) }), recorder);
  assert.equal(recorder.failed("beta", { note: "timeout" }), recorder);
  assert.equal(recorder.skipped("gamma"), recorder);

  const snapshot = recorder.snapshot();
  assert.deepEqual(snapshot.expected, ["alpha", "beta", "gamma"]);
  assert.deepEqual(snapshot.checks, [
    { id: "alpha", status: "ok", count: 0, note: "empty", evidenceHash },
    { id: "beta", status: "failed", count: null, note: "timeout", evidenceHash: null },
    { id: "gamma", status: "skipped", count: null, note: "", evidenceHash: null }
  ]);
  assert.equal(recorder.hashText("proof"), evidenceHash);

  // snapshot() returns copies, so callers cannot change recorder state
  snapshot.checks[0].note = "changed";
  snapshot.expected.push("extra");
  assert.equal(recorder.finalize().checks[0].note, "empty");
  assert.equal(recorder.snapshot().expected.length, 3);
  assert.throws(() => recorder.ok("alpha"), /already finished/);
  assert.throws(() => recorder.expect("delta"), /already finished/);
});

test("recorder errors catch mistakes in job code", () => {
  const expectError = (build, pattern) => {
    assert.throws(() => build(createRecorder()), ZeroProofError);
    assert.throws(() => build(createRecorder()), pattern);
  };

  expectError((r) => r.finalize(), /declared no expected checks/);
  expectError((r) => r.expect(), /at least one check id/);
  expectError((r) => r.expect(""), /non-empty strings/);
  expectError((r) => r.expect("   "), /non-empty strings/);
  expectError((r) => r.expect(5), /non-empty strings/);
  expectError((r) => r.expect("a", "a"), /Duplicate expected check id/);
  expectError((r) => r.ok("a"), /Declare expected checks/);
  expectError((r) => { r.expect("a"); r.ok("b"); }, /not declared with expect/);
  expectError((r) => { r.expect("a"); r.ok("a"); r.expect("b"); }, /before reporting any check/);
  expectError((r) => { r.expect("a"); r.ok("a"); r.failed("a"); }, /already reported/);
  expectError((r) => { r.expect("a"); r.ok("a", null); }, /plain object/);
  expectError((r) => { r.expect("a"); r.ok("a", { count: -1 }); }, /non-negative safe integer/);
  expectError((r) => { r.expect("a"); r.ok("a", { count: 1.5 }); }, /non-negative safe integer/);
  expectError((r) => { r.expect("a"); r.ok("a", { count: 2 ** 53 }); }, /non-negative safe integer/);
  expectError((r) => { r.expect("a"); r.ok("a", { count: -0 }); }, /non-negative safe integer/);
  expectError((r) => { r.expect("a"); r.ok("a", { count: "0" }); }, /non-negative safe integer/);
  expectError((r) => { r.expect("a"); r.ok("a", { note: 5 }); }, /note must be a string/);
  expectError((r) => { r.expect("a"); r.ok("a", { note: "\uD800" }); }, /not valid text/);
  expectError((r) => { r.expect("a"); r.ok("a", { evidenceHash: "A".repeat(64) }); }, /lowercase sha256/);
  expectError((r) => { r.expect("a"); r.ok("a", { evidenceHash: "a".repeat(63) }); }, /lowercase sha256/);
  expectError((r) => { r.expect("a"); r.ok("a", { extra: true }); }, /Unknown check option/);
  expectError((r) => { r.expect("a"); r.failed("a", { count: -5 }); }, /non-negative safe integer/);
  expectError((r) => { r.expect("a"); r.skipped("a", null); }, /plain object/);
  expectError((r) => { r.expect("a"); r.ok("a"); r.finalize(); r.finalize(); }, /already finished/);
});

test("a failed and a skipped check keep count and note options", () => {
  const recorder = createRecorder();
  recorder.expect("a", "b");
  recorder.failed("a", { count: 4, note: "4 errors", evidenceHash: "a".repeat(64) });
  recorder.skipped("b", { count: 0, note: "disabled" });
  assert.deepEqual(recorder.finalize().checks, [
    { id: "a", status: "failed", count: 4, note: "4 errors", evidenceHash: "a".repeat(64) },
    { id: "b", status: "skipped", count: 0, note: "disabled", evidenceHash: null }
  ]);
});

test("recorder hashText can feed evidenceHash without a file", () => {
  const recorder = createRecorder();
  recorder.expect("a");
  recorder.ok("a", { evidenceHash: recorder.hashText("inline evidence") });
  const check = recorder.finalize().checks[0];
  assert.equal(check.evidenceHash, createHash("sha256").update("inline evidence", "utf8").digest("hex"));
});
