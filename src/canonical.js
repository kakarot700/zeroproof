// Shared core: src/core.js sets globalThis.ZeroProofCore.
// It has no Node.js APIs, so the browser can load the same file as a script.
// site/zeroproof-core.js is an exact copy for the browser; run `npm run sync:core`.
import "./core.js";

const core = globalThis.ZeroProofCore;

export const VERSION = core.VERSION;
export const MAX_CHECKS = core.MAX_CHECKS;
export const MAX_RECEIPT_BYTES = core.MAX_RECEIPT_BYTES;
export const MAX_KEY_FILE_BYTES = core.MAX_KEY_FILE_BYTES;
export const CANONICAL_VECTOR = core.CANONICAL_VECTOR;
export const canonicalize = core.canonicalize;
export const canonicalizeReceipt = core.canonicalizeReceipt;
export const compareCodePoints = core.compareCodePoints;
export const analyzeReceipt = core.analyzeReceipt;
export const verifyReceiptCore = core.verifyReceipt;
export const isSha256Hex = core.isSha256Hex;
export const isPublicKeyB64 = core.isPublicKeyB64;
export const isSignatureB64 = core.isSignatureB64;
export const isIsoTimestamp = core.isIsoTimestamp;
export const isPlainObject = core.isPlainObject;

export default core;
