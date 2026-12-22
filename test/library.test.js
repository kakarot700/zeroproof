import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { stat } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  CANONICAL_VECTOR,
  canonicalize,
  canonicalizeReceipt,
  hashBytes,
  hashEvidence,
  hashReceipt,
  keygen,
  loadKey,
  receiptHash,
  runJob,
  saveKey,
  sha256Hex,
  signReceipt,
  verifyReceipt
} from "../src/index.js";
import {
  COMPLETE_JOB,
  makeRealKey,
  readJsonFile,
  tempDir,
  writeText
} from "../test-utils/helpers.js";

test("public API: keygen, saveKey, loadKey, signReceipt, hashReceipt, verifyReceipt and hashing", async (t) => {
  const dir = await tempDir(t);
  const keyPath = path.join(dir, "key.json");

  // keygen and saveKey
  const generated = keygen();
  assert.equal(generated.type, "zeroproof-key/0.1");
  assert.equal(generated.algorithm, "Ed25519");
  assert.equal(generated.demo, false);
  assert.equal(generated.warning, undefined);
  assert.match(generated.privateKey, /^[A-Za-z0-9+/]+=*$/);
  const demo = keygen({ demo: true });
  assert.equal(demo.demo, true);
  assert.match(demo.warning, /DEMO KEY ONLY/);

  const resolved = await saveKey(keyPath, generated);
  assert.equal(resolved, keyPath);
  if (process.platform !== "win32") {
    assert.equal((await stat(keyPath)).mode & 0o777, 0o600);
  }
  assert.deepEqual(await readJsonFile(keyPath), generated);
  await assert.rejects(saveKey(keyPath, keygen()), /Key file already exists/);
  assert.deepEqual(await readJsonFile(keyPath), generated);

  // loadKey from a path, URL and object
  const loadedFull = await loadKey(keyPath);
  assert.equal(loadedFull.publicKey, generated.publicKey);
  assert.ok(loadedFull.privateKey);
  assert.equal(loadedFull.demo, false);
  const privateHandle = await loadKey(keyPath, { requirePrivate: true });
  assert.ok(privateHandle.privateKey);
  assert.equal(privateHandle.privateKey.asymmetricKeyType, "ed25519");
  assert.equal(privateHandle.publicKey, generated.publicKey);
  const fromUrl = await loadKey(pathToFileURL(keyPath), { requirePrivate: true });
  assert.equal(fromUrl.publicKey, generated.publicKey);
  assert.equal((await loadKey(generated)).publicKey, generated.publicKey);
  await assert.rejects(loadKey(path.join(dir, "missing.json")), /Cannot read key file/);
  await assert.rejects(loadKey({ type: "nope" }), /type must be "zeroproof-key\/0\.1"/);

  // saveKey accepts a loaded handle and refuses a public-only key
  const secondPath = path.join(dir, "copy.json");
  await saveKey(secondPath, privateHandle);
  assert.equal((await readJsonFile(secondPath)).publicKey, generated.publicKey);
  const publicOnlyKeyPath = path.join(dir, "public-key.json");
  await writeText(publicOnlyKeyPath, JSON.stringify({ ...generated, privateKey: undefined }, null, 2) + "\n");
  const publicOnlyHandle = await loadKey(publicOnlyKeyPath);
  assert.equal(publicOnlyHandle.privateKey, null);
  assert.equal(publicOnlyHandle.publicKey, generated.publicKey);
  const publicOnlyPath = path.join(dir, "public-only.json");
  await assert.rejects(saveKey(publicOnlyPath, publicOnlyHandle), /no private key/i);
  assert.equal(existsSync(publicOnlyPath), false);
  await assert.rejects(saveKey(publicOnlyPath, { ...generated, privateKey: undefined }), /has no privateKey/);
  assert.equal(existsSync(publicOnlyPath), false);
  const replacement = keygen();
  await saveKey(secondPath, replacement, { force: true });
  assert.equal((await readJsonFile(secondPath)).publicKey, replacement.publicKey);

  // canonicalize and hashing
  assert.equal(canonicalize(CANONICAL_VECTOR.input), CANONICAL_VECTOR.canonical);
  assert.equal(await sha256Hex(CANONICAL_VECTOR.canonical), CANONICAL_VECTOR.sha256);

  // signReceipt with plain keygen output
  const draft = {
    job: "library-job",
    runId: "lib-run-1",
    createdAt: "2026-12-22T00:00:00.000Z",
    expected: ["a", "b"],
    checks: [
      { id: "a", status: "ok", count: 0, note: "zero" },
      { id: "b", status: "skipped", note: "later" }
    ]
  };
  const receipt = signReceipt(draft, generated);
  assert.equal(receipt.v, "zeroproof/0.1");
  assert.equal(receipt.complete, false);
  assert.equal(receipt.prev, null);
  assert.equal(receipt.publicKey, generated.publicKey);
  const digest = await hashReceipt(receipt);
  assert.match(digest, /^[0-9a-f]{64}$/);
  assert.equal(digest, await receiptHash(receipt));
  assert.equal(digest, await sha256Hex(canonicalizeReceipt(receipt)));

  const verified = await verifyReceipt(receipt, { publicKey: privateHandle });
  assert.equal(verified.valid, true);
  assert.equal(verified.complete, false);
  assert.equal(verified.ok, false);
  assert.equal(verified.verdict, "INCOMPLETE");
  assert.equal(verified.signature.valid, true);
  assert.equal(verified.signature.trust, "pinned");
  assert.equal(verified.chain.ok, true);
  assert.deepEqual(verified.analysis.skipped, ["b"]);

  const unpinned = await verifyReceipt(receipt);
  assert.equal(unpinned.valid, true);
  assert.equal(unpinned.signature.trust, "self-signed");
  assert.equal(unpinned.verdict, "INCOMPLETE");
  assert.deepEqual(unpinned.analysis.skipped, ["b"]);

  // A complete receipt and a prev chain verified with a previous receipt.
  const completeDraft = {
    ...draft,
    checks: [
      { id: "a", status: "ok", count: 0 },
      { id: "b", status: "ok", count: 2 }
    ]
  };
  const first = signReceipt(completeDraft, privateHandle);
  const firstReport = await verifyReceipt(first, { publicKey: generated.publicKey });
  assert.equal(firstReport.verdict, "COMPLETE");
  assert.equal(firstReport.ok, true);
  assert.equal(firstReport.valid, true);

  const firstHash = await hashReceipt(first);
  const second = signReceipt({ ...completeDraft, runId: "lib-run-2", prev: firstHash }, generated);
  assert.equal(second.prev, firstHash);
  const chained = await verifyReceipt(second, { publicKey: generated.publicKey, previous: first });
  assert.equal(chained.chain.ok, true);
  assert.equal(chained.chain.checked, true);
  assert.equal(chained.verdict, "COMPLETE");
  assert.equal(chained.ok, true);
  const unchained = await verifyReceipt(second, { publicKey: generated.publicKey });
  assert.equal(unchained.chain.ok, false);
  assert.equal(unchained.chain.checked, false);
  assert.equal(unchained.valid, false);
  assert.equal(unchained.verdict, "INCOMPLETE");

  // A valid key that does not match is a failed verification, not an error.
  const other = keygen();
  const wrongKey = await verifyReceipt(first, { publicKey: other.publicKey });
  assert.equal(wrongKey.valid, false);
  assert.equal(wrongKey.verdict, "INCOMPLETE");
  assert.match(wrongKey.signature.reason, /different key than the trusted key/);
  const wrongReceiptKey = await verifyReceipt(first, { publicKey: { nope: true } });
  assert.equal(wrongReceiptKey.valid, false);
  assert.match(wrongReceiptKey.signature.reason, /trusted public key is not standard base64/);
  const notAReceipt = await verifyReceipt(null);
  assert.equal(notAReceipt.verdict, "INCOMPLETE");
  assert.equal(notAReceipt.ok, false);

  // Input errors for signReceipt are clear ZeroProofError messages.
  assert.throws(() => signReceipt(null, generated), /signReceipt needs a receipt object/);
  assert.throws(() => signReceipt(draft, keyPath), /needs a key object, not a path/);
  assert.throws(() => signReceipt(draft, publicOnlyHandle), /no private key/i);
  assert.throws(
    () => signReceipt({ job: "x", expected: [], checks: [] }, generated),
    /Cannot build a valid receipt: expected must contain at least one check id/
  );
  assert.throws(
    () => signReceipt({ job: "x", expected: ["a"], checks: "nope" }, generated),
    /checks must be an array of check objects/
  );
  assert.throws(() => signReceipt({ job: "x", expected: ["a"], checks: [1] }, generated), /Each check must be an object/);

  // hashBytes and hashEvidence agree for bytes, buffers, array buffers, paths and URLs.
  const evidencePath = path.join(dir, "evidence.bin");
  await writeText(evidencePath, "hello");
  const bytes = Uint8Array.from([104, 101, 108, 108, 111]);
  const expectedHash = await sha256Hex("hello");
  assert.equal(hashBytes(bytes), expectedHash);
  assert.equal(hashBytes(Buffer.from("hello")), expectedHash);
  assert.equal(hashBytes(bytes.buffer), expectedHash);
  assert.equal(await hashEvidence(evidencePath), expectedHash);
  assert.equal(await hashEvidence(pathToFileURL(evidencePath)), expectedHash);
  assert.equal(await hashEvidence(bytes), expectedHash);
  assert.equal(await hashEvidence(bytes.buffer), expectedHash);
  assert.equal(await hashEvidence(Buffer.from("hello")), expectedHash);
  assert.throws(() => hashBytes("hello"), /hashBytes needs a Uint8Array, Buffer or ArrayBuffer/);
  await assert.rejects(hashEvidence(42), /hashEvidence needs a file path, URL, Uint8Array, Buffer or ArrayBuffer/);
});

test("runJob supports function and file jobs, key paths and handles, and prev links", async (t) => {
  const dir = await tempDir(t);
  const { keyPath, key: keyData } = await makeRealKey(dir);
  const key = await loadKey(keyPath, { requirePrivate: true });
  const createdAt = "2026-12-22T00:00:00.000Z";
  const evidenceHash = hashBytes(Buffer.from("zero bytes"));

  // Function job with a loaded key handle.
  const receipt = await runJob({
    key,
    jobId: "function-job",
    runId: "fn-run",
    createdAt,
    job: async (recorder) => {
      recorder.expect("inbox", "spam");
      recorder.ok("inbox", { count: 0, note: "0 new", evidenceHash });
      recorder.ok("spam", { count: 0 });
    }
  });
  assert.equal(receipt.job, "function-job");
  assert.equal(receipt.runId, "fn-run");
  assert.equal(receipt.createdAt, createdAt);
  assert.equal(receipt.complete, true);
  assert.equal(receipt.prev, null);
  assert.equal(receipt.checks[0].evidenceHash, evidenceHash);
  const report = await verifyReceipt(receipt, { publicKey: keyData.publicKey });
  assert.equal(report.verdict, "COMPLETE");
  assert.equal(report.ok, true);

  // File job with a key path and a prev link to the function job receipt.
  await writeText(path.join(dir, "second.mjs"), COMPLETE_JOB);
  const previousHash = await hashReceipt(receipt);
  const fileReceipt = await runJob({
    job: path.join(dir, "second.mjs"),
    key: keyPath,
    prev: previousHash,
    runId: "file-run",
    createdAt
  });
  assert.equal(fileReceipt.job, "second");
  assert.equal(fileReceipt.runId, "file-run");
  assert.equal(fileReceipt.prev, previousHash);
  assert.equal(fileReceipt.complete, true);
  const fileReport = await verifyReceipt(fileReceipt, { publicKey: keyData.publicKey, previous: receipt });
  assert.equal(fileReport.verdict, "COMPLETE");
  assert.equal(fileReport.ok, true);
  assert.equal(fileReport.chain.ok, true);
  assert.equal(fileReport.chain.checked, true);

  // A plain keygen() object works and the default jobId is "job".
  const plainKey = keygen();
  const plainReceipt = await runJob({
    key: plainKey,
    job: (recorder) => {
      recorder.expect("one");
      recorder.ok("one", { count: 0 });
    }
  });
  assert.equal(plainReceipt.job, "job");
  assert.match(plainReceipt.runId, /^[0-9a-f-]{36}$/);
  const plainReport = await verifyReceipt(plainReceipt, { publicKey: plainKey.publicKey });
  assert.equal(plainReport.verdict, "COMPLETE");

  // Validation and error paths.
  await assert.rejects(runJob(), /runJob needs options\.job as a job file path or a job function/);
  await assert.rejects(runJob("nope"), /runJob needs an options object/);
  await assert.rejects(runJob({ job: 42, key: keyPath }), /options\.job as a job file path or a job function/);
  await assert.rejects(runJob({ job: () => {} }), /runJob needs options\.key/);
  await assert.rejects(runJob({ key }), /runJob needs options\.job as a job file path or a job function/);
  await assert.rejects(
    runJob({ job: path.join(dir, "second.mjs"), key: keyPath, prev: "bad" }),
    /prev must be null or a lowercase sha256 hex string/
  );
  await assert.rejects(runJob({ key, job: async () => {} }), /Job declared no expected checks/);
  await assert.rejects(
    runJob({
      key,
      job: (recorder) => {
        recorder.expect("a");
        throw new Error("boom");
      }
    }),
    /Job failed: boom/
  );
  await assert.rejects(
    runJob({ key: keyPath, job: path.join(dir, "missing.mjs") }),
    /Cannot load job module/
  );
  const publicOnlyKeyPath = path.join(dir, "public-only.json");
  await writeText(publicOnlyKeyPath, JSON.stringify({ ...keyData, privateKey: undefined }, null, 2) + "\n");
  const publicOnly = await loadKey(publicOnlyKeyPath);
  assert.equal(publicOnly.privateKey, null);
  await assert.rejects(runJob({ key: publicOnly, job: () => {} }), /no private key/i);
  await assert.rejects(
    runJob({ key: path.join(dir, "missing-key.json"), job: () => {} }),
    /Cannot read key file/
  );
});
