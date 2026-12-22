import { randomUUID } from "node:crypto";
import path from "node:path";
import { pathToFileURL } from "node:url";
import core from "./canonical.js";
import { asKeyHandle, loadKey } from "./crypto.js";
import { ZeroProofError } from "./errors.js";
import { buildSignedReceipt } from "./receipt.js";
import { createRecorder } from "./recorder.js";

/**
 * Load a job module, run it with a recorder and return a signed receipt.
 * The job id is the job file name without its extension.
 */
export async function runJobFile({
  jobPath,
  key,
  prev = null,
  runId = randomUUID(),
  createdAt = new Date().toISOString()
}) {
  if (!key || !key.privateKey) throw new ZeroProofError("A key with a privateKey is needed to run a job");

  const absoluteJobPath = path.resolve(jobPath);
  const jobId = path.basename(absoluteJobPath, path.extname(absoluteJobPath));
  if (!jobId) throw new ZeroProofError("Cannot make a job id from the job file name: " + jobPath);

  let module;
  try {
    module = await import(pathToFileURL(absoluteJobPath).href);
  } catch (error) {
    throw new ZeroProofError("Cannot load job module " + absoluteJobPath + ": " + error.message);
  }
  if (typeof module.default !== "function") {
    throw new ZeroProofError("Job module must default-export a function: " + absoluteJobPath);
  }

  const recorder = createRecorder();
  try {
    await module.default(recorder);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new ZeroProofError("Job failed: " + detail);
  }

  const { expected, checks } = recorder.finalize();
  return buildSignedReceipt({
    job: jobId,
    runId,
    createdAt,
    expected,
    checks,
    prev,
    privateKey: key.privateKey,
    publicKey: key.publicKey
  });
}

/**
 * Run a job and return a signed receipt.
 *
 * @param {object} options
 * @param {string|((recorder: object) => void|Promise<void>)} options.job Path to a job
 *   module, or a job function that receives the recorder.
 * @param {string|URL|object} options.key Key file path, or a key from keygen(),
 *   loadKey(), or validateKeyFile(). It must include the private key.
 * @param {string} [options.jobId="job"] Job id when options.job is a function.
 *   File jobs use the file name without its extension.
 * @param {string|null} [options.prev=null] Receipt hash of the previous receipt.
 * @param {string} [options.runId] Defaults to a random UUID.
 * @param {string} [options.createdAt] Defaults to the current time in ISO 8601.
 * @returns {Promise<object>} signed receipt
 */
export async function runJob(options = {}) {
  if (!core.isPlainObject(options)) throw new ZeroProofError("runJob needs an options object");
  const { job, key: keySource } = options;
  if (typeof job !== "string" && typeof job !== "function") {
    throw new ZeroProofError("runJob needs options.job as a job file path or a job function");
  }
  if (keySource === undefined || keySource === null) {
    throw new ZeroProofError("runJob needs options.key");
  }
  if (job instanceof URL) {
    throw new ZeroProofError("runJob needs options.job as a file path string or a function");
  }

  const key = typeof keySource === "string" || keySource instanceof URL
    ? await loadKey(keySource, { requirePrivate: true })
    : asKeyHandle(keySource, { requirePrivate: true });

  const prev = options.prev ?? null;
  if (prev !== null && !core.isSha256Hex(prev)) {
    throw new ZeroProofError("prev must be null or a lowercase sha256 hex string");
  }

  if (typeof job === "string") {
    return runJobFile({
      jobPath: job,
      key,
      prev,
      runId: options.runId,
      createdAt: options.createdAt
    });
  }

  const jobId = options.jobId ?? "job";
  const recorder = createRecorder();
  try {
    await job(recorder);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new ZeroProofError("Job failed: " + detail);
  }

  const { expected, checks } = recorder.finalize();
  return buildSignedReceipt({
    job: jobId,
    runId: options.runId ?? randomUUID(),
    createdAt: options.createdAt ?? new Date().toISOString(),
    expected,
    checks,
    prev,
    privateKey: key.privateKey,
    publicKey: key.publicKey
  });
}
