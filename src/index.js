/*
 * ZeroProof library API.
 *
 * Stable exports for application code:
 *   canonicalize(value)                         canonical JSON text
 *   hashReceipt(receipt)                        Promise<string> sha256 of the receipt body
 *   signReceipt(receipt, key)                   build and sign a receipt object
 *   verifyReceipt(receipt, options)             Promise<report> signature, chain, outcomes
 *   runJob({ job, key, jobId, prev, runId, createdAt })  Promise<receipt>
 *   keygen(options)                             make a new key file object
 *   loadKey(source, options)                    Promise<key handle> from a file or object
 *   saveKey(filePath, key, options)             Promise<string> write a key file (mode 0600)
 *   hashEvidence(input)                         Promise<string> sha256 of a file path, URL or bytes
 *   hashBytes(bytes)                            sha256 hex of bytes
 *
 * The other exports are the lower-level building blocks used by the CLI.
 * The package has zero npm dependencies and needs Node.js 24 or newer.
 */
export {
  VERSION,
  MAX_CHECKS,
  MAX_RECEIPT_BYTES,
  MAX_KEY_FILE_BYTES,
  CANONICAL_VECTOR,
  canonicalize,
  canonicalizeReceipt,
  compareCodePoints,
  analyzeReceipt,
  isSha256Hex,
  isPublicKeyB64,
  isSignatureB64,
  isIsoTimestamp,
  isPlainObject,
  default as core
} from "./canonical.js";

export { ZeroProofError } from "./errors.js";

export {
  DEMO_WARNING,
  KEY_TYPE,
  generateKeyFile,
  generateKeyFile as keygen,
  validateKeyFile,
  loadKeyFile,
  writeKeyFile,
  asKeyHandle,
  loadKey,
  saveKey,
  signCanonical,
  verifyCanonicalSignature,
  sha256Hex
} from "./crypto.js";

export { createRecorder, hashFile, hashText, hashBytes, hashEvidence } from "./recorder.js";

export {
  signReceipt,
  buildSignedReceipt,
  completeFromChecks,
  receiptHash,
  hashReceipt,
  verifyReceipt,
  verifyPreviousForLink,
  formatVerifyReport,
  formatRunReport,
  formatShow
} from "./receipt.js";

export { runJob, runJobFile } from "./run.js";
export { runCli, CLI_VERSION } from "./cli.js";
