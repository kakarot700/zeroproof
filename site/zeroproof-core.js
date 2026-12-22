/*
 * ZeroProof core (receipt format v0.1).
 *
 * This file is plain JavaScript with no imports and no Node.js APIs.
 * The Node.js library imports it for its side effect, so both sides use
 * the same canonical JSON, format checks and verification rules.
 * The browser loads site/zeroproof-core.js, an exact copy of this file, as a
 * classic script (globalThis.ZeroProofCore). Run `npm run sync:core` after edits.
 */
(function (global) {
  "use strict";

  const VERSION = "zeroproof/0.1";
  // Reference verifier limits. These are safety limits, not format fields.
  const MAX_CHECKS = 1000;
  const MAX_RECEIPT_BYTES = 1048576;
  const MAX_KEY_FILE_BYTES = 16384;
  const STATUSES = Object.freeze(["ok", "failed", "skipped"]);
  const TOP_FIELDS = Object.freeze([
    "v", "job", "runId", "createdAt", "expected", "checks",
    "complete", "prev", "signature", "publicKey"
  ]);
  const CHECK_FIELDS = Object.freeze(["id", "status", "count", "note", "evidenceHash"]);

  const SHA256_RE = /^[0-9a-f]{64}$/;
  const PUBLIC_KEY_RE = /^[A-Za-z0-9+/]{43}=$/;
  const SIGNATURE_RE = /^[A-Za-z0-9+/]{86}==$/;
  const ISO_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:Z|([+-])(\d{2}):(\d{2}))$/;

  function isPlainObject(value) {
    if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
    const proto = Object.getPrototypeOf(value);
    return proto === Object.prototype || proto === null;
  }

  function has(object, key) {
    return Object.prototype.hasOwnProperty.call(object, key);
  }

  function isWellFormedString(value) {
    for (let i = 0; i < value.length; i += 1) {
      const code = value.charCodeAt(i);
      if (code >= 0xd800 && code <= 0xdbff) {
        const next = value.charCodeAt(i + 1);
        if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
        i += 1;
      } else if (code >= 0xdc00 && code <= 0xdfff) {
        return false;
      }
    }
    return true;
  }

  // Compare by Unicode code point. Python's sort_keys and UTF-8 byte order
  // use the same order. JavaScript's default sort compares UTF-16 units,
  // which differs for characters above U+FFFF, so do not use it here.
  function compareCodePoints(a, b) {
    let i = 0;
    let j = 0;
    while (i < a.length && j < b.length) {
      const ca = a.codePointAt(i);
      const cb = b.codePointAt(j);
      if (ca !== cb) return ca < cb ? -1 : 1;
      i += ca > 0xffff ? 2 : 1;
      j += cb > 0xffff ? 2 : 1;
    }
    if (i < a.length) return 1;
    if (j < b.length) return -1;
    return 0;
  }

  function quoteString(value) {
    let out = '"';
    for (let i = 0; i < value.length; i += 1) {
      const code = value.charCodeAt(i);
      if (code === 0x22) {
        out += '\\"';
      } else if (code === 0x5c) {
        out += "\\\\";
      } else if (code === 0x08) {
        out += "\\b";
      } else if (code === 0x09) {
        out += "\\t";
      } else if (code === 0x0a) {
        out += "\\n";
      } else if (code === 0x0c) {
        out += "\\f";
      } else if (code === 0x0d) {
        out += "\\r";
      } else if (code < 0x20) {
        out += "\\u" + code.toString(16).padStart(4, "0");
      } else if (code >= 0xd800 && code <= 0xdbff) {
        const next = value.charCodeAt(i + 1);
        if (!(next >= 0xdc00 && next <= 0xdfff)) {
          throw new TypeError("canonical JSON does not allow lone surrogates");
        }
        out += value[i] + value[i + 1];
        i += 1;
      } else if (code >= 0xdc00 && code <= 0xdfff) {
        throw new TypeError("canonical JSON does not allow lone surrogates");
      } else {
        out += value[i];
      }
    }
    return out + '"';
  }

  /*
   * Canonical JSON:
   * - object keys sorted by Unicode code point, recursively
   * - no whitespace
   * - strings: only quote, backslash and control characters are escaped;
   *   non-ASCII characters stay as they are
   * - numbers: safe integers only, base 10, -0 becomes 0
   */
  function canonicalize(value) {
    const active = new Set();

    function encode(item) {
      if (item === null) return "null";
      if (item === true) return "true";
      if (item === false) return "false";

      if (typeof item === "number") {
        if (!Number.isSafeInteger(item)) {
          throw new TypeError("canonical JSON only allows safe integers as numbers");
        }
        return Object.is(item, -0) ? "0" : String(item);
      }

      if (typeof item === "string") return quoteString(item);

      if (Array.isArray(item)) {
        if (active.has(item)) throw new TypeError("canonical JSON cannot encode a circular structure");
        active.add(item);
        let out = "[";
        for (let i = 0; i < item.length; i += 1) {
          if (i > 0) out += ",";
          out += encode(item[i]);
        }
        active.delete(item);
        return out + "]";
      }

      if (isPlainObject(item)) {
        if (active.has(item)) throw new TypeError("canonical JSON cannot encode a circular structure");
        active.add(item);
        const keys = Object.keys(item).sort(compareCodePoints);
        let out = "{";
        for (let i = 0; i < keys.length; i += 1) {
          if (i > 0) out += ",";
          out += quoteString(keys[i]) + ":" + encode(item[keys[i]]);
        }
        active.delete(item);
        return out + "}";
      }

      throw new TypeError("canonical JSON cannot encode a value of type " + typeof item);
    }

    return encode(value);
  }

  // Canonical bytes of a receipt with "signature" removed. These are the
  // bytes that are signed, and the bytes whose SHA-256 is the receipt hash.
  function canonicalizeReceipt(receipt) {
    if (!isPlainObject(receipt)) throw new TypeError("receipt must be a JSON object");
    const unsigned = {};
    for (const key of Object.keys(receipt)) {
      if (key !== "signature") unsigned[key] = receipt[key];
    }
    return canonicalize(unsigned);
  }

  function isSha256Hex(value) {
    return typeof value === "string" && SHA256_RE.test(value);
  }

  function isPublicKeyB64(value) {
    return typeof value === "string" && PUBLIC_KEY_RE.test(value);
  }

  function isSignatureB64(value) {
    return typeof value === "string" && SIGNATURE_RE.test(value);
  }

  function isLeapYear(year) {
    return year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  }

  function isIsoTimestamp(value) {
    if (typeof value !== "string") return false;
    const match = ISO_RE.exec(value);
    if (!match) return false;
    const year = Number(match[1]);
    const month = Number(match[2]);
    const day = Number(match[3]);
    const hour = Number(match[4]);
    const minute = Number(match[5]);
    const second = Number(match[6]);
    if (month < 1 || month > 12) return false;
    const monthDays = [31, isLeapYear(year) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if (day < 1 || day > monthDays[month - 1]) return false;
    if (hour > 23 || minute > 59 || second > 59) return false;
    if (match[7] !== undefined) {
      const offsetHour = Number(match[8]);
      const offsetMinute = Number(match[9]);
      if (offsetHour > 23 || offsetMinute > 59) return false;
    }
    return !Number.isNaN(Date.parse(value));
  }

  function checkLabel(value, name, errors) {
    if (typeof value !== "string" || value.trim().length === 0) {
      errors.push(name + " must be a non-empty string");
      return false;
    }
    if (!isWellFormedString(value)) {
      errors.push(name + " contains an invalid Unicode surrogate");
      return false;
    }
    return true;
  }

  /*
   * Analyze a receipt without cryptography.
   * Format errors mean the receipt does not follow v0.1.
   * Missing, failed and skipped checks are not format errors: they are
   * valid, signed facts that make a receipt incomplete.
   */
  function analyzeReceipt(receipt) {
    const formatErrors = [];
    const result = {
      formatErrors,
      expected: [],
      checkRows: [],
      missing: [],
      failed: [],
      skipped: [],
      duplicate: [],
      unexpected: [],
      okCount: 0,
      expectedComplete: null,
      completeAgrees: false,
      completeFlag: null
    };

    if (!isPlainObject(receipt)) {
      formatErrors.push("receipt must be a JSON object");
      return result;
    }

    for (const key of Object.keys(receipt)) {
      if (!TOP_FIELDS.includes(key)) formatErrors.push("unexpected field: " + key);
    }
    for (const key of TOP_FIELDS) {
      if (!has(receipt, key)) formatErrors.push("missing field: " + key);
    }

    if (has(receipt, "v") && receipt.v !== VERSION) {
      formatErrors.push("v must be " + JSON.stringify(VERSION));
    }
    if (has(receipt, "job")) checkLabel(receipt.job, "job", formatErrors);
    if (has(receipt, "runId")) checkLabel(receipt.runId, "runId", formatErrors);
    if (has(receipt, "createdAt") && !isIsoTimestamp(receipt.createdAt)) {
      formatErrors.push("createdAt must be an ISO 8601 timestamp with a time zone");
    }

    // expected: non-empty array of unique check ids
    let expectedOk = false;
    const expectedIds = [];
    if (has(receipt, "expected")) {
      if (!Array.isArray(receipt.expected)) {
        formatErrors.push("expected must be an array of check ids");
      } else {
        if (receipt.expected.length === 0) {
          formatErrors.push("expected must contain at least one check id");
        }
        if (receipt.expected.length > MAX_CHECKS) {
          formatErrors.push("expected must contain at most " + MAX_CHECKS + " check ids");
        } else {
          let entriesOk = true;
          const seenExpected = new Set();
          for (let i = 0; i < receipt.expected.length; i += 1) {
            const id = receipt.expected[i];
            if (!checkLabel(id, "expected[" + i + "]", formatErrors)) {
              entriesOk = false;
              continue;
            }
            if (seenExpected.has(id)) {
              formatErrors.push("duplicate expected check id: " + id);
              entriesOk = false;
              continue;
            }
            seenExpected.add(id);
            expectedIds.push(id);
          }
          expectedOk = entriesOk && receipt.expected.length > 0;
        }
      }
    }
    result.expected = expectedIds.slice();

    // checks: array of check objects
    const rows = [];
    let checksArrayOk = false;
    if (has(receipt, "checks")) {
      if (!Array.isArray(receipt.checks)) {
        formatErrors.push("checks must be an array");
      } else if (receipt.checks.length > MAX_CHECKS) {
        formatErrors.push("checks must contain at most " + MAX_CHECKS + " entries");
      } else {
        checksArrayOk = true;
        for (let i = 0; i < receipt.checks.length; i += 1) {
          const entry = receipt.checks[i];
          const at = "checks[" + i + "]";
          if (!isPlainObject(entry)) {
            formatErrors.push(at + " must be an object");
            continue;
          }
          for (const key of Object.keys(entry)) {
            if (!CHECK_FIELDS.includes(key)) formatErrors.push("unexpected field: " + at + "." + key);
          }
          for (const key of CHECK_FIELDS) {
            if (!has(entry, key)) formatErrors.push("missing field: " + at + "." + key);
          }

          const row = {
            index: i,
            id: null,
            status: null,
            count: null,
            note: "",
            evidenceHash: null
          };

          if (has(entry, "id") && checkLabel(entry.id, at + ".id", formatErrors)) {
            row.id = entry.id;
          }
          if (has(entry, "status")) {
            if (STATUSES.includes(entry.status)) row.status = entry.status;
            else formatErrors.push(at + ".status must be \"ok\", \"failed\" or \"skipped\"");
          }
          if (has(entry, "count")) {
            const countOk = entry.count === null ||
              (Number.isSafeInteger(entry.count) && entry.count >= 0 && !Object.is(entry.count, -0));
            if (countOk) row.count = entry.count;
            else formatErrors.push(at + ".count must be null or a non-negative safe integer");
          }
          if (has(entry, "note")) {
            if (typeof entry.note === "string" && isWellFormedString(entry.note)) row.note = entry.note;
            else formatErrors.push(at + ".note must be a string");
          }
          if (has(entry, "evidenceHash")) {
            if (entry.evidenceHash === null || isSha256Hex(entry.evidenceHash)) row.evidenceHash = entry.evidenceHash;
            else formatErrors.push(at + ".evidenceHash must be null or a lowercase sha256 hex string");
          }
          if (row.id !== null) rows.push(row);
        }
      }
    }
    result.checkRows = rows;

    if (has(receipt, "complete")) {
      if (typeof receipt.complete === "boolean") result.completeFlag = receipt.complete;
      else formatErrors.push("complete must be a boolean");
    }
    if (has(receipt, "prev") && !(receipt.prev === null || isSha256Hex(receipt.prev))) {
      formatErrors.push("prev must be null or a lowercase sha256 hex string");
    }
    if (has(receipt, "signature") && !isSignatureB64(receipt.signature)) {
      formatErrors.push("signature must be standard base64 for 64 bytes");
    }
    if (has(receipt, "publicKey") && !isPublicKeyB64(receipt.publicKey)) {
      formatErrors.push("publicKey must be standard base64 for 32 bytes");
    }

    // Cross-check check ids against expected ids.
    const expectedSet = new Set(expectedIds);
    const seenChecks = new Set();
    const duplicate = [];
    const unexpected = [];
    const seenUnexpected = new Set();
    for (const row of rows) {
      if (seenChecks.has(row.id)) {
        if (!duplicate.includes(row.id)) {
          duplicate.push(row.id);
          formatErrors.push("duplicate check id: " + row.id);
        }
      } else {
        seenChecks.add(row.id);
      }
      if (!expectedSet.has(row.id)) {
        if (!seenUnexpected.has(row.id)) {
          seenUnexpected.add(row.id);
          unexpected.push(row.id);
          formatErrors.push("check id is not in expected: " + row.id);
        }
      }
    }
    result.duplicate = duplicate;
    result.unexpected = unexpected;

    let allExpectedOnceOk = expectedOk && checksArrayOk && expectedIds.length > 0;
    for (const id of expectedIds) {
      const own = rows.filter((row) => row.id === id);
      if (own.length === 0) result.missing.push(id);
      if (own.some((row) => row.status === "failed")) result.failed.push(id);
      if (own.some((row) => row.status === "skipped")) result.skipped.push(id);
      if (own.length === 1 && own[0].status === "ok") result.okCount += 1;
      else allExpectedOnceOk = false;
    }

    if (expectedOk && checksArrayOk) {
      result.expectedComplete = allExpectedOnceOk && duplicate.length === 0 && unexpected.length === 0;
      result.completeAgrees = result.completeFlag !== null && result.completeFlag === result.expectedComplete;
    } else {
      result.expectedComplete = null;
      result.completeAgrees = false;
    }

    return result;
  }

  // The one cross-language canonical JSON test vector. The same values live
  // in test/vectors/canonical.json and docs/SPEC.md.
  const CANONICAL_VECTOR = Object.freeze({
    input: {
      z: [3, { b: "é", a: true }, null],
      a: "line\nbreak \"quoted\" \\ slash / tab\t ctl:\u0001",
      "é": "café ☕ 😀",
      n: -42,
      empty: {},
      list: ["☕", "😀"]
    },
    canonical: "{\"a\":\"line\\nbreak \\\"quoted\\\" \\\\ slash / tab\\t ctl:\\u0001\",\"empty\":{},\"list\":[\"☕\",\"😀\"],\"n\":-42,\"z\":[3,{\"a\":true,\"b\":\"é\"},null],\"é\":\"café ☕ 😀\"}",
    sha256: "d54a309ccfea7d09677be56db8ec3c8fc3a12160a905740f821c9517ee067a3e"
  });

  /*
   * Verify a parsed receipt with injected crypto functions.
   *
   * options:
   *   trustedPublicKey: base64 key or null (null = use the key in the receipt)
   *   previousReceipt:  parsed previous receipt, or null
   *   verifySignature:  async (publicKeyB64, signatureB64, messageString) => boolean
   *   sha256Hex:        async (messageString) => lowercase hex string
   *
   * The CLI injects node:crypto. The browser injects WebCrypto.
   */
  async function verifyReceipt(receipt, options) {
    const settings = options || {};
    const trustedPublicKey = settings.trustedPublicKey == null ? null : settings.trustedPublicKey;
    const previousReceipt = settings.previousReceipt == null ? null : settings.previousReceipt;
    const verifySignature = settings.verifySignature;
    const sha256Hex = settings.sha256Hex;
    if (typeof verifySignature !== "function" || typeof sha256Hex !== "function") {
      throw new TypeError("verifyReceipt needs verifySignature and sha256Hex functions");
    }

    const analysis = analyzeReceipt(receipt);
    const inspectable = isPlainObject(receipt);

    let bodyText = null;
    let bodyError = null;
    if (inspectable) {
      try {
        bodyText = canonicalizeReceipt(receipt);
      } catch (error) {
        bodyError = error && error.message ? error.message : String(error);
      }
    }

    const signature = {
      valid: false,
      checked: false,
      trust: trustedPublicKey === null ? "self-signed" : "pinned",
      reason: ""
    };

    if (trustedPublicKey !== null && !isPublicKeyB64(trustedPublicKey)) {
      signature.reason = "the trusted public key is not standard base64 for 32 bytes";
    } else if (!inspectable) {
      signature.trust = trustedPublicKey === null ? "none" : "pinned";
      signature.reason = "the receipt is not a JSON object";
    } else if (!isPublicKeyB64(receipt.publicKey)) {
      signature.reason = "the receipt has no valid 32-byte publicKey";
    } else if (!isSignatureB64(receipt.signature)) {
      signature.reason = "the receipt has no valid 64-byte signature";
    } else if (bodyText === null) {
      signature.reason = "the receipt cannot be canonicalized: " + bodyError;
    } else if (trustedPublicKey !== null && receipt.publicKey !== trustedPublicKey) {
      signature.reason = "the receipt was signed by a different key than the trusted key";
    } else {
      const key = trustedPublicKey === null ? receipt.publicKey : trustedPublicKey;
      try {
        const ok = await verifySignature(key, receipt.signature, bodyText);
        signature.checked = true;
        signature.valid = ok === true;
        if (!signature.valid) signature.reason = "the signature does not match the receipt bytes";
      } catch (error) {
        signature.checked = false;
        signature.valid = false;
        signature.reason = "the signature could not be checked: " + (error && error.message ? error.message : String(error));
      }
    }

    const chain = { ok: false, checked: false, reason: "", actualPrev: null };
    if (!inspectable) {
      chain.reason = "the receipt is not a JSON object";
    } else if (!(receipt.prev === null || isSha256Hex(receipt.prev))) {
      chain.reason = "prev must be null or a lowercase sha256 hex string";
    } else if (receipt.prev === null) {
      chain.ok = true;
      chain.checked = true;
      chain.reason = "no previous receipt (first receipt in the chain)";
    } else if (previousReceipt === null) {
      chain.checked = false;
      chain.reason = "prev is set; the previous receipt is needed to check the chain";
    } else {
      chain.checked = true;
      let previousText = null;
      try {
        previousText = canonicalizeReceipt(previousReceipt);
      } catch (error) {
        chain.reason = "the previous receipt cannot be canonicalized: " + (error && error.message ? error.message : String(error));
      }
      if (previousText !== null) {
        try {
          chain.actualPrev = await sha256Hex(previousText);
        } catch (error) {
          chain.reason = "the previous receipt hash could not be computed: " + (error && error.message ? error.message : String(error));
        }
      }
      if (previousText !== null && chain.actualPrev !== null) {
        if (chain.actualPrev !== receipt.prev) {
          chain.reason = "prev does not match the hash of the previous receipt";
        } else {
          const previousAnalysis = analyzeReceipt(previousReceipt);
          let problem = null;
          if (previousAnalysis.formatErrors.length > 0) {
            problem = "the previous receipt has format errors";
          } else if (!previousAnalysis.completeAgrees) {
            problem = "the previous receipt complete flag does not agree with its checks";
          } else if (!isPlainObject(receipt) || !isPublicKeyB64(receipt.publicKey)) {
            problem = "the current receipt has no valid publicKey for the chain";
          } else {
            const key = trustedPublicKey === null ? receipt.publicKey : trustedPublicKey;
            if (previousReceipt.publicKey !== key) {
              problem = trustedPublicKey === null
                ? "the previous receipt was signed by a different key than the current receipt"
                : "the previous receipt was signed by a different key than the trusted key";
            } else {
              try {
                const previousOk = await verifySignature(key, previousReceipt.signature, previousText);
                if (previousOk !== true) problem = "the previous receipt signature is invalid";
              } catch (error) {
                problem = "the previous receipt signature could not be checked: " + (error && error.message ? error.message : String(error));
              }
            }
          }
          if (problem !== null) {
            chain.reason = problem;
          } else {
            chain.ok = true;
            chain.reason = "matches the previous receipt and its signature is valid" +
              (previousReceipt.prev === null ? "" : "; earlier history was not checked");
          }
        }
      }
    }

    const valid = analysis.formatErrors.length === 0 && analysis.completeAgrees === true &&
      signature.valid === true && chain.ok === true;
    const complete = valid && analysis.expectedComplete === true && analysis.completeFlag === true;

    const issues = [];
    for (const error of analysis.formatErrors) issues.push("format: " + error);
    if (analysis.expectedComplete !== null && !analysis.completeAgrees) {
      issues.push("the complete flag does not agree with the checks");
    }
    if (!signature.valid) issues.push("signature: " + signature.reason);
    if (!chain.ok) issues.push("chain: " + chain.reason);
    if (analysis.missing.length > 0) issues.push("missing checks: " + analysis.missing.join(", "));
    if (analysis.failed.length > 0) issues.push("failed checks: " + analysis.failed.join(", "));
    if (analysis.skipped.length > 0) issues.push("skipped checks: " + analysis.skipped.join(", "));

    return {
      ok: complete,
      valid,
      complete,
      verdict: complete ? "COMPLETE" : "INCOMPLETE",
      signature,
      chain,
      analysis,
      issues
    };
  }

  global.ZeroProofCore = Object.freeze({
    VERSION,
    MAX_CHECKS,
    MAX_RECEIPT_BYTES,
    MAX_KEY_FILE_BYTES,
    STATUSES,
    TOP_FIELDS,
    CHECK_FIELDS,
    CANONICAL_VECTOR,
    canonicalize,
    canonicalizeReceipt,
    compareCodePoints,
    analyzeReceipt,
    verifyReceipt,
    isSha256Hex,
    isPublicKeyB64,
    isSignatureB64,
    isIsoTimestamp,
    isPlainObject
  });
})(typeof globalThis !== "undefined" ? globalThis : this);
