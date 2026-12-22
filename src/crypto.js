import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify
} from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import core from "./canonical.js";
import { ZeroProofError } from "./errors.js";
import { writeFileAtomic } from "./fs-atomic.js";

const KEY_TYPE = "zeroproof-key/0.1";
const ALGORITHM = "Ed25519";
const DEMO_WARNING = "DEMO KEY ONLY. This key is public and not secret. Do not use it to sign real receipts.";
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function rawPublicKey(publicKeyObject) {
  const der = publicKeyObject.export({ type: "spki", format: "der" });
  if (der.length !== ED25519_SPKI_PREFIX.length + 32) {
    throw new ZeroProofError("Unexpected Ed25519 public key length");
  }
  return Buffer.from(der.subarray(der.length - 32));
}

export function publicKeyObjectFromBase64(publicKeyB64) {
  if (!core.isPublicKeyB64(publicKeyB64)) {
    throw new ZeroProofError("Public key must be standard base64 for 32 raw Ed25519 bytes");
  }
  const raw = Buffer.from(publicKeyB64, "base64");
  if (raw.length !== 32) throw new ZeroProofError("Public key must decode to 32 bytes");
  return createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
    format: "der",
    type: "spki"
  });
}

function privateKeyObjectFromBase64(privateKeyB64) {
  if (typeof privateKeyB64 !== "string" || privateKeyB64.length === 0) {
    throw new ZeroProofError("privateKey must be a non-empty base64 string");
  }
  let key;
  try {
    key = createPrivateKey({
      key: Buffer.from(privateKeyB64, "base64"),
      format: "der",
      type: "pkcs8"
    });
  } catch (error) {
    throw new ZeroProofError("privateKey is not valid base64 PKCS#8 DER: " + error.message);
  }
  if (key.asymmetricKeyType !== "ed25519") {
    throw new ZeroProofError("privateKey is not an Ed25519 key");
  }
  return key;
}

/**
 * Make a new Ed25519 key file object. A demo key is marked in the file.
 *
 * @param {{demo?: boolean}} [options]
 * @returns {{type: string, algorithm: string, publicKey: string, privateKey: string, demo: boolean, warning?: string}}
 *   key file object; save it with saveKey() or writeKeyFile().
 */
export function generateKeyFile({ demo = false } = {}) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const keyFile = {
    type: KEY_TYPE,
    algorithm: ALGORITHM,
    publicKey: rawPublicKey(publicKey).toString("base64"),
    privateKey: privateKey.export({ type: "pkcs8", format: "der" }).toString("base64"),
    demo: demo === true
  };
  if (demo === true) keyFile.warning = DEMO_WARNING;
  return keyFile;
}

/**
 * Check a parsed key file. Returns the key objects plus metadata.
 *
 * @param {object} data Parsed key file object.
 * @param {{requirePrivate?: boolean, source?: string}} [options]
 * @returns {object} key handle with publicKey, privateKey (KeyObject or null),
 *   publicKeyObject, demo, warning and raw.
 */
export function validateKeyFile(data, { requirePrivate = false, source = "key file" } = {}) {
  if (!core.isPlainObject(data)) throw new ZeroProofError(source + " must be a JSON object");
  if (data.type !== KEY_TYPE) throw new ZeroProofError(source + " type must be " + JSON.stringify(KEY_TYPE));
  if (data.algorithm !== ALGORITHM) throw new ZeroProofError(source + " algorithm must be " + JSON.stringify(ALGORITHM));
  if (!core.isPublicKeyB64(data.publicKey)) {
    throw new ZeroProofError(source + " publicKey must be standard base64 for 32 raw Ed25519 bytes");
  }
  if (typeof data.demo !== "boolean") throw new ZeroProofError(source + " must have a boolean demo field");

  const publicKeyObject = publicKeyObjectFromBase64(data.publicKey);
  let privateKeyObject = null;
  if (data.privateKey !== undefined) {
    privateKeyObject = privateKeyObjectFromBase64(data.privateKey);
    const derived = rawPublicKey(createPublicKey(privateKeyObject)).toString("base64");
    if (derived !== data.publicKey) {
      throw new ZeroProofError(source + " privateKey does not match its publicKey");
    }
  } else if (requirePrivate) {
    throw new ZeroProofError(source + " has no privateKey");
  }

  return {
    type: data.type,
    algorithm: data.algorithm,
    publicKey: data.publicKey,
    privateKey: privateKeyObject,
    publicKeyObject,
    demo: data.demo,
    warning: data.demo ? (typeof data.warning === "string" ? data.warning : DEMO_WARNING) : null,
    raw: data
  };
}

/**
 * Load and validate a key file from disk. The file size is limited to
 * MAX_KEY_FILE_BYTES (16 KiB).
 *
 * @param {string|URL} filePath
 * @param {{requirePrivate?: boolean}} [options]
 * @returns {Promise<object>} key handle
 */
export async function loadKeyFile(filePath, { requirePrivate = false } = {}) {
  let buffer;
  try {
    buffer = await readFile(filePath);
  } catch (error) {
    throw new ZeroProofError("Cannot read key file " + filePath + ": " + error.message);
  }
  if (buffer.length > core.MAX_KEY_FILE_BYTES) {
    throw new ZeroProofError(
      "Key file is too large: " + filePath + " is " + buffer.length +
      " bytes (limit " + core.MAX_KEY_FILE_BYTES + " bytes)"
    );
  }
  let data;
  try {
    data = JSON.parse(buffer.toString("utf8").replace(/^\uFEFF/, ""));
  } catch (error) {
    throw new ZeroProofError("Key file is not valid JSON: " + filePath + ": " + error.message);
  }
  return validateKeyFile(data, { requirePrivate, source: "key file " + filePath });
}

/**
 * Write a key file atomically (mode 0600). A new key file never overwrites an
 * existing file unless force is true. Callers must not log key contents.
 *
 * @param {string} filePath
 * @param {object} keyFile Key file object to serialize.
 * @param {{force?: boolean}} [options]
 * @returns {Promise<string>} resolved path of the written key file
 */
export async function writeKeyFile(filePath, keyFile, { force = false } = {}) {
  const resolved = path.resolve(filePath);
  try {
    await writeFileAtomic(resolved, JSON.stringify(keyFile, null, 2) + "\n", {
      mode: 0o600,
      overwrite: force
    });
  } catch (error) {
    if (error.code === "EEXIST") {
      throw new ZeroProofError("Key file already exists: " + resolved + " (use --force to overwrite it)");
    }
    throw new ZeroProofError("Cannot write key file " + resolved + ": " + error.message);
  }
  return resolved;
}

/**
 * Turn an in-memory key source into a validated key handle. A handle that is
 * already validated is returned as is.
 *
 * @param {object} key Key file object or key handle.
 * @param {{requirePrivate?: boolean}} [options]
 * @returns {object} key handle
 */
export function asKeyHandle(key, { requirePrivate = true } = {}) {
  if (key && key.raw && key.publicKeyObject) {
    if (requirePrivate && !key.privateKey) {
      throw new ZeroProofError("This key has no private key. Load it with { requirePrivate: true } to sign.");
    }
    return key;
  }
  return validateKeyFile(key, { requirePrivate, source: "key" });
}

/**
 * Load a key from a file path or URL, or validate an in-memory key object.
 *
 * @param {string|URL|object} source Key file path, URL, keygen() output, or key object.
 * @param {{requirePrivate?: boolean}} [options] Set requirePrivate for signing.
 * @returns {Promise<object>} key handle
 */
export async function loadKey(source, { requirePrivate = false } = {}) {
  if (typeof source === "string" || source instanceof URL) {
    return loadKeyFile(source, { requirePrivate });
  }
  return validateKeyFile(source, { requirePrivate, source: "key" });
}

/**
 * Save a keygen() output or a loaded key handle to a key file atomically.
 * The new file uses mode 0600 and is never overwritten unless force is true.
 *
 * @param {string} filePath
 * @param {object} key Keygen output or key handle. It must include the private key.
 * @param {{force?: boolean}} [options]
 * @returns {Promise<string>} resolved path of the written key file
 */
export async function saveKey(filePath, key, { force = false } = {}) {
  const handle = asKeyHandle(key, { requirePrivate: true });
  return writeKeyFile(filePath, handle.raw, { force });
}

export function signCanonical(text, privateKeyObject) {
  return sign(null, Buffer.from(text, "utf8"), privateKeyObject).toString("base64");
}

// Async so the shared verifier can await it next to WebCrypto in the browser.
export async function verifyCanonicalSignature(publicKeyB64, signatureB64, text) {
  try {
    const publicKeyObject = publicKeyObjectFromBase64(publicKeyB64);
    return verify(
      null,
      Buffer.from(text, "utf8"),
      publicKeyObject,
      Buffer.from(signatureB64, "base64")
    );
  } catch {
    return false;
  }
}

export async function sha256Hex(text) {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export { DEMO_WARNING, KEY_TYPE };
