import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import core from "./canonical.js";
import { ZeroProofError } from "./errors.js";

const CHECK_OPTIONS = new Set(["count", "note", "evidenceHash"]);

/**
 * SHA-256 hex digest of bytes.
 *
 * @param {Uint8Array|ArrayBuffer} bytes A Uint8Array, Buffer or ArrayBuffer.
 * @returns {string} lowercase hex digest
 */
export function hashBytes(bytes) {
  let buffer;
  if (bytes instanceof Uint8Array) {
    buffer = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  } else if (bytes instanceof ArrayBuffer) {
    buffer = Buffer.from(bytes);
  } else {
    throw new ZeroProofError("hashBytes needs a Uint8Array, Buffer or ArrayBuffer");
  }
  return createHash("sha256").update(buffer).digest("hex");
}

/**
 * SHA-256 hex digest of a file, URL or bytes. Use this in jobs to attach
 * evidence hashes to checks.
 *
 * @param {string|URL|Uint8Array|ArrayBuffer} input File path, file URL, or bytes.
 * @returns {Promise<string>} lowercase hex digest
 */
export async function hashEvidence(input) {
  if (typeof input === "string" || input instanceof URL) return hashFile(input);
  if (input instanceof Uint8Array || input instanceof ArrayBuffer) return hashBytes(input);
  throw new ZeroProofError("hashEvidence needs a file path, URL, Uint8Array, Buffer or ArrayBuffer");
}

/**
 * SHA-256 hex digest of a file.
 *
 * @param {string|URL} filePath
 * @returns {Promise<string>} lowercase hex digest
 */
export async function hashFile(filePath) {
  if (typeof filePath !== "string" && !(filePath instanceof URL)) {
    throw new ZeroProofError("hashFile needs a file path");
  }
  const target = filePath instanceof URL ? filePath : path.resolve(filePath);
  const data = await readFile(target);
  return createHash("sha256").update(data).digest("hex");
}

/**
 * SHA-256 hex digest of a UTF-8 string.
 *
 * @param {string} text
 * @returns {string} lowercase hex digest
 */
export function hashText(text) {
  if (typeof text !== "string") throw new ZeroProofError("hashText needs a string");
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function normalizeCheckOptions(options) {
  if (options === undefined) options = {};
  if (!core.isPlainObject(options)) {
    throw new ZeroProofError("Check options must be a plain object");
  }
  for (const key of Object.keys(options)) {
    if (!CHECK_OPTIONS.has(key)) throw new ZeroProofError("Unknown check option: " + key);
  }

  let count = null;
  if (options.count !== undefined && options.count !== null) {
    if (!Number.isSafeInteger(options.count) || options.count < 0 || Object.is(options.count, -0)) {
      throw new ZeroProofError("count must be null or a non-negative safe integer");
    }
    count = options.count;
  }

  let note = "";
  if (options.note !== undefined) {
    if (typeof options.note !== "string") throw new ZeroProofError("note must be a string");
    // canonicalize() rejects lone surrogates. Check the note the same way.
    try {
      core.canonicalize(options.note);
    } catch (error) {
      throw new ZeroProofError("note is not valid text: " + error.message);
    }
    note = options.note;
  }

  let evidenceHash = null;
  if (options.evidenceHash !== undefined && options.evidenceHash !== null) {
    if (!core.isSha256Hex(options.evidenceHash)) {
      throw new ZeroProofError("evidenceHash must be a lowercase sha256 hex string, for example from hashFile()");
    }
    evidenceHash = options.evidenceHash;
  }

  return { count, note, evidenceHash };
}

/**
 * Recorder passed to a job function.
 *
 *   expect("news", "reddit", "mastodon")
 *   ok("news", { count: 0, note: "0 new mentions", evidenceHash: await hashFile("news.json") })
 *   failed("mastodon", { note: "timeout after 10s" })
 *   skipped("reddit", { note: "not configured" })
 */
export function createRecorder() {
  const expected = [];
  const checks = [];
  let started = false;
  let finished = false;

  function ensureOpen() {
    if (finished) throw new ZeroProofError("Recorder is already finished");
  }

  function expect(...ids) {
    ensureOpen();
    if (started) {
      throw new ZeroProofError("Declare all expected checks with expect() before reporting any check");
    }
    const flat = [];
    for (const item of ids) {
      if (Array.isArray(item)) flat.push(...item);
      else flat.push(item);
    }
    if (flat.length === 0) throw new ZeroProofError("expect() needs at least one check id");
    for (const id of flat) {
      if (typeof id !== "string" || id.trim().length === 0) {
        throw new ZeroProofError("Check ids must be non-empty strings");
      }
      try {
        core.canonicalize(id);
      } catch (error) {
        throw new ZeroProofError("Check id is not valid text: " + error.message);
      }
      if (expected.includes(id)) throw new ZeroProofError("Duplicate expected check id: " + id);
      if (expected.length >= core.MAX_CHECKS) {
        throw new ZeroProofError("A job may declare at most " + core.MAX_CHECKS + " expected checks");
      }
      expected.push(id);
    }
    return api;
  }

  function report(status, id, options) {
    ensureOpen();
    if (expected.length === 0) {
      throw new ZeroProofError("Declare expected checks with expect() before reporting a check");
    }
    if (typeof id !== "string" || id.trim().length === 0) {
      throw new ZeroProofError("Check ids must be non-empty strings");
    }
    if (!expected.includes(id)) {
      throw new ZeroProofError("Check id was not declared with expect(): " + id);
    }
    if (checks.some((check) => check.id === id)) {
      throw new ZeroProofError("Check already reported: " + id);
    }
    const normalized = normalizeCheckOptions(options);
    started = true;
    checks.push({ id, status, ...normalized });
    return api;
  }

  const api = {
    expect,
    ok(id, options) {
      return report("ok", id, options);
    },
    failed(id, options) {
      return report("failed", id, options);
    },
    skipped(id, options) {
      return report("skipped", id, options);
    },
    hashFile,
    hashText,
    hashBytes,
    hashEvidence,
    snapshot() {
      return {
        expected: expected.slice(),
        checks: checks.map((check) => ({ ...check }))
      };
    },
    finalize() {
      ensureOpen();
      if (expected.length === 0) {
        throw new ZeroProofError("Job declared no expected checks");
      }
      finished = true;
      return api.snapshot();
    }
  };

  return api;
}
