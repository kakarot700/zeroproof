import { randomUUID } from "node:crypto";
import core from "./canonical.js";
import { asKeyHandle, sha256Hex, signCanonical, verifyCanonicalSignature } from "./crypto.js";
import { ZeroProofError } from "./errors.js";

function joinIds(ids) {
  return ids.length > 0 ? ids.join(", ") : "none";
}

function cleanNote(note, maxLength = 80) {
  const flat = String(note).replace(/\s+/g, " ").trim();
  if (flat.length <= maxLength) return flat;
  return flat.slice(0, maxLength - 1) + "…";
}

export function completeFromChecks(expected, checks) {
  const checkIds = checks.map((check) => check.id);
  if (new Set(checkIds).size !== checkIds.length) return false;
  for (const check of checks) {
    if (!expected.includes(check.id)) return false;
  }
  return expected.length > 0 && expected.every((id) => {
    const own = checks.filter((check) => check.id === id);
    return own.length === 1 && own[0].status === "ok";
  });
}

/**
 * Build and sign a receipt. The signature covers the canonical JSON of the
 * receipt with the "signature" field removed.
 */
export function buildSignedReceipt({
  job,
  runId = randomUUID(),
  createdAt = new Date().toISOString(),
  expected,
  checks,
  prev = null,
  privateKey,
  publicKey
}) {
  if (!privateKey) throw new ZeroProofError("A private key is needed to sign a receipt");
  if (!Array.isArray(expected)) throw new ZeroProofError("expected must be an array of check ids");
  if (!Array.isArray(checks)) throw new ZeroProofError("checks must be an array of check objects");
  const expectedCopy = expected.slice();
  const checkCopies = checks.map((check) => {
    if (!core.isPlainObject(check)) throw new ZeroProofError("Each check must be an object");
    return {
      id: check.id,
      status: check.status,
      count: check.count ?? null,
      note: check.note ?? "",
      evidenceHash: check.evidenceHash ?? null
    };
  });
  const complete = completeFromChecks(expectedCopy, checkCopies);

  const unsigned = {
    v: core.VERSION,
    job,
    runId,
    createdAt,
    expected: expectedCopy,
    checks: checkCopies,
    complete,
    prev,
    publicKey
  };

  // canonicalizeReceipt removes "signature" when it is present, so this is
  // the same text for signing and for hashing.
  const bodyText = core.canonicalizeReceipt(unsigned);
  const signature = signCanonical(bodyText, privateKey);

  const receipt = {
    v: unsigned.v,
    job: unsigned.job,
    runId: unsigned.runId,
    createdAt: unsigned.createdAt,
    expected: unsigned.expected,
    checks: unsigned.checks,
    complete: unsigned.complete,
    prev: unsigned.prev,
    signature,
    publicKey: unsigned.publicKey
  };

  const analysis = core.analyzeReceipt(receipt);
  if (analysis.formatErrors.length > 0) {
    throw new ZeroProofError("Cannot build a valid receipt: " + analysis.formatErrors.join("; "));
  }
  if (!analysis.completeAgrees) {
    throw new ZeroProofError("Cannot build a valid receipt: complete flag does not agree with checks");
  }
  return receipt;
}

/**
 * Build and sign a receipt from plain fields.
 *
 * @param {object} receipt Receipt fields: job, expected, checks; optional runId,
 *   createdAt and prev. The complete flag is recomputed from the checks.
 * @param {object} key Key from keygen(), loadKey(), or validateKeyFile(). It
 *   must include the private key.
 * @returns {object} signed receipt
 */
export function signReceipt(receipt, key) {
  if (!core.isPlainObject(receipt)) throw new ZeroProofError("signReceipt needs a receipt object");
  if (typeof key === "string" || key instanceof URL) {
    throw new ZeroProofError(
      "signReceipt needs a key object, not a path. Use await loadKey(path, { requirePrivate: true }) first."
    );
  }
  const handle = asKeyHandle(key, { requirePrivate: true });
  return buildSignedReceipt({
    job: receipt.job,
    runId: receipt.runId ?? randomUUID(),
    createdAt: receipt.createdAt ?? new Date().toISOString(),
    expected: receipt.expected,
    checks: receipt.checks,
    prev: receipt.prev ?? null,
    privateKey: handle.privateKey,
    publicKey: handle.publicKey
  });
}

/**
 * Compute the receipt hash: SHA-256 hex of the canonical receipt without its
 * signature. This is the value used by the prev field of the next receipt.
 *
 * @param {object} receipt Parsed receipt (the signature field is ignored).
 * @returns {Promise<string>} lowercase hex digest
 */
export async function hashReceipt(receipt) {
  return sha256Hex(core.canonicalizeReceipt(receipt));
}

/** Alias of hashReceipt() kept for the original 0.1.0 exports. */
export const receiptHash = hashReceipt;

/**
 * Verify a parsed receipt with node:crypto Ed25519 and SHA-256.
 *
 * @param {object} receipt Parsed receipt.
 * @param {{publicKey?: string|object|null, previous?: object|null}} [options]
 *   publicKey: trusted base64 public key, or a key object from loadKey() or
 *   keygen(). null uses the publicKey inside the receipt and marks the trust as
 *   self-signed. previous: parsed previous receipt for the prev hash chain.
 * @returns {Promise<object>} report with ok, valid, complete, verdict,
 *   signature, chain, analysis and issues. ok is true only when the receipt is
 *   valid, complete and signed by the trusted key.
 */
export function verifyReceipt(receipt, { publicKey = null, previous = null } = {}) {
  let trustedPublicKey = publicKey ?? null;
  if (trustedPublicKey !== null && typeof trustedPublicKey === "object") {
    trustedPublicKey = typeof trustedPublicKey.publicKey === "string" ? trustedPublicKey.publicKey : trustedPublicKey;
  }
  return core.verifyReceipt(receipt, {
    trustedPublicKey,
    previousReceipt: previous ?? null,
    verifySignature: verifyCanonicalSignature,
    sha256Hex
  });
}

/**
 * Check a previous receipt before a new receipt links to it with prev.
 * The previous receipt may be incomplete, but it must be well formed and
 * validly signed by the same key. Earlier links are not checked here.
 */
export async function verifyPreviousForLink(previousReceipt, publicKey) {
  const analysis = core.analyzeReceipt(previousReceipt);
  if (analysis.formatErrors.length > 0) {
    throw new ZeroProofError("Previous receipt is not valid: " + analysis.formatErrors.join("; "));
  }
  if (!analysis.completeAgrees) {
    throw new ZeroProofError("Previous receipt complete flag does not agree with its checks");
  }
  if (previousReceipt.publicKey !== publicKey) {
    throw new ZeroProofError("Previous receipt was signed by a different key than the key file");
  }
  const bodyText = core.canonicalizeReceipt(previousReceipt);
  const signatureOk = await verifyCanonicalSignature(publicKey, previousReceipt.signature, bodyText);
  if (!signatureOk) throw new ZeroProofError("Previous receipt signature is invalid");
  return sha256Hex(bodyText);
}

function outcomeLines(analysis) {
  return [
    "checks: " + analysis.okCount + " of " + analysis.expected.length + " expected checks ok",
    "missing: " + joinIds(analysis.missing),
    "failed: " + joinIds(analysis.failed),
    "skipped: " + joinIds(analysis.skipped)
  ];
}

export function formatVerifyReport(report, receipt) {
  const lines = [report.verdict];
  if (core.isPlainObject(receipt)) {
    lines.push("job: " + (typeof receipt.job === "string" ? receipt.job : "(invalid)"));
    lines.push("runId: " + (typeof receipt.runId === "string" ? receipt.runId : "(invalid)"));
  }

  const sig = report.signature;
  if (sig.valid) {
    lines.push("signature: valid (" + (sig.trust === "pinned" ? "trusted key" : "self-signed key, NOT PINNED") + ")");
  } else {
    lines.push("signature: INVALID - " + sig.reason);
  }
  if (sig.trust === "pinned") {
    lines.push("trust: pinned to the --pub key");
  } else if (sig.trust === "self-signed") {
    lines.push("trust: NOT PINNED - used publicKey from the receipt");
  } else {
    lines.push("trust: NOT CHECKED - no key could be used");
  }

  const chain = report.chain;
  if (chain.ok) lines.push("chain: ok - " + chain.reason);
  else if (!chain.checked) lines.push("chain: NOT CHECKED - " + chain.reason);
  else lines.push("chain: INVALID - " + chain.reason);

  for (const line of outcomeLines(report.analysis)) lines.push(line);

  const problems = report.issues.filter((issue) =>
    !issue.startsWith("missing checks:") &&
    !issue.startsWith("failed checks:") &&
    !issue.startsWith("skipped checks:"));
  if (problems.length > 0) {
    lines.push("issues:");
    for (const problem of problems) lines.push("  - " + problem);
  }
  return lines.join("\n");
}

export function formatRunReport(receipt) {
  const analysis = core.analyzeReceipt(receipt);
  return [receipt.complete ? "COMPLETE" : "INCOMPLETE", ...outcomeLines(analysis)].join("\n");
}

/**
 * Short human-readable receipt summary. This does not check the signature.
 */
export function formatShow(receipt) {
  const analysis = core.analyzeReceipt(receipt);
  if (analysis.formatErrors.length > 0) {
    throw new ZeroProofError("Receipt is not valid:\n  - " + analysis.formatErrors.join("\n  - "));
  }

  const lines = [
    "ZeroProof receipt " + receipt.v,
    "job: " + receipt.job,
    "runId: " + receipt.runId,
    "createdAt: " + receipt.createdAt,
    "complete: " + (receipt.complete ? "yes" : "no") +
      (receipt.complete === analysis.expectedComplete ? "" : " (DISAGREES WITH CHECKS)"),
    "expected (" + analysis.expected.length + "): " + analysis.expected.join(", "),
    "checks:"
  ];

  for (const row of analysis.checkRows) {
    const count = row.count === null ? "-" : String(row.count);
    const note = cleanNote(row.note);
    lines.push(
      "  " + row.status.padEnd(7) + " " + row.id.padEnd(18) + " count=" + count.padEnd(5) +
      (note.length > 0 ? "  " + note : "")
    );
  }

  lines.push(
    "missing: " + joinIds(analysis.missing),
    "failed: " + joinIds(analysis.failed),
    "skipped: " + joinIds(analysis.skipped),
    "prev: " + (receipt.prev === null ? "null" : receipt.prev),
    "publicKey: " + receipt.publicKey,
    "Signature not checked. Run: zeroproof verify <receipt.json> [--pub key.json]"
  );
  return lines.join("\n");
}
