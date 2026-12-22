import { readFile } from "node:fs/promises";
import path from "node:path";
import { MAX_CHECKS, MAX_RECEIPT_BYTES, VERSION, isPlainObject } from "./canonical.js";
import { DEMO_WARNING, generateKeyFile, loadKeyFile, writeKeyFile } from "./crypto.js";
import { ZeroProofError } from "./errors.js";
import { writeFileAtomic } from "./fs-atomic.js";
import {
  formatRunReport,
  formatShow,
  formatVerifyReport,
  verifyPreviousForLink,
  verifyReceipt
} from "./receipt.js";
import { runJobFile } from "./run.js";

const CLI_VERSION = "0.1.0";

const USAGE = `ZeroProof ${CLI_VERSION} - signed proof that checks really ran

Usage:
  zeroproof keygen --out key.json [--demo] [--force]
  zeroproof run <job.mjs> --key key.json --out receipt.json [--prev receipt.json]
  zeroproof verify <receipt.json> [--pub key.json] [--prev receipt.json]
  zeroproof show <receipt.json>
  zeroproof --help | --version

Commands:
  keygen   Write a new Ed25519 key file. --demo marks a key for demos only.
  run      Run a job module and sign its receipt. --prev links to a previous receipt.
  verify   Check signature, prev chain, expected checks and the complete flag.
           Without --pub, verify uses the publicKey inside the receipt and warns
           that the key is not pinned. Exit 0 only when valid and complete.
  show     Print a short human-readable summary. This does not check signatures.

Limits:
  Receipt files up to 1 MiB. Key files up to 16 KiB. At most ${MAX_CHECKS} checks.
  A receipt with a version other than ${VERSION} is an input error (exit 1).

Exit codes:
  0  success; for run and verify, complete and valid
  2  run or verify: not complete, or not valid (receipt or proof is not trusted)
  1  usage, input or internal error`;

class UsageError extends Error {}

function parseCommandArgs(argv, { values = [], flags = [] } = {}) {
  const valueNames = new Set(values);
  const flagNames = new Set(flags);
  const result = {
    values: Object.create(null),
    flags: Object.create(null),
    positionals: []
  };
  let literal = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!literal && arg === "--") {
      literal = true;
      continue;
    }
    if (!literal && arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      const name = eq === -1 ? arg : arg.slice(0, eq);
      const inline = eq === -1 ? null : arg.slice(eq + 1);

      if (flagNames.has(name)) {
        if (inline !== null) throw new UsageError(name + " does not take a value");
        result.flags[name] = true;
        continue;
      }
      if (valueNames.has(name)) {
        let value;
        if (inline !== null) {
          value = inline;
        } else {
          if (i + 1 >= argv.length) throw new UsageError(name + " needs a value");
          value = argv[i + 1];
          i += 1;
        }
        if (value.length === 0) throw new UsageError(name + " needs a non-empty value");
        if (name in result.values) throw new UsageError(name + " was given more than once");
        result.values[name] = value;
        continue;
      }
      throw new UsageError("Unknown option: " + name);
    }
    if (!literal && arg.startsWith("-") && arg !== "-") {
      throw new UsageError("Unknown option: " + arg);
    }
    result.positionals.push(arg);
  }
  return result;
}

function requireValue(parsed, name) {
  if (parsed.values[name] === undefined) throw new UsageError(name + " is required");
  return parsed.values[name];
}

function requirePositionals(parsed, count, command) {
  if (parsed.positionals.length !== count) {
    throw new UsageError(
      command + " needs exactly " + count + " " + (count === 1 ? "file argument" : "file arguments") +
      " (got " + parsed.positionals.length + ")"
    );
  }
}

async function readJsonFile(filePath, label) {
  const resolved = path.resolve(filePath);
  let buffer;
  try {
    buffer = await readFile(resolved);
  } catch (error) {
    throw new ZeroProofError("Cannot read " + label + " " + resolved + ": " + error.message);
  }
  if (buffer.length > MAX_RECEIPT_BYTES) {
    throw new ZeroProofError(
      label + " is too large: " + resolved + " is " + buffer.length +
      " bytes (limit " + MAX_RECEIPT_BYTES + " bytes)"
    );
  }
  try {
    return JSON.parse(buffer.toString("utf8").replace(/^\uFEFF/, ""));
  } catch (error) {
    throw new ZeroProofError(label + " is not valid JSON: " + resolved + ": " + error.message);
  }
}

function assertSupportedReceiptVersion(data, label, resolved) {
  if (isPlainObject(data) && typeof data.v === "string" && data.v !== VERSION) {
    throw new ZeroProofError(
      "Unsupported receipt version in " + label + " " + resolved + ": " + JSON.stringify(data.v) +
      ". This CLI supports " + JSON.stringify(VERSION) + "."
    );
  }
}

async function readReceiptFile(filePath, label) {
  const resolved = path.resolve(filePath);
  const data = await readJsonFile(filePath, label);
  assertSupportedReceiptVersion(data, label, resolved);
  return data;
}

async function writeJsonFile(filePath, data) {
  const resolved = path.resolve(filePath);
  try {
    await writeFileAtomic(resolved, JSON.stringify(data, null, 2) + "\n", {
      mode: 0o644,
      overwrite: true
    });
  } catch (error) {
    throw new ZeroProofError("Cannot write receipt " + resolved + ": " + error.message);
  }
  return resolved;
}

async function commandKeygen(rest, out, err) {
  const parsed = parseCommandArgs(rest, {
    values: ["--out"],
    flags: ["--demo", "--force"]
  });
  requirePositionals(parsed, 0, "keygen");
  const outPath = requireValue(parsed, "--out");
  const demo = parsed.flags["--demo"] === true;
  const force = parsed.flags["--force"] === true;

  const keyFile = generateKeyFile({ demo });
  const resolved = await writeKeyFile(outPath, keyFile, { force });
  if (demo) {
    out("Wrote DEMO key file: " + resolved);
    out("Public key: " + keyFile.publicKey);
    err("warning: " + DEMO_WARNING);
  } else {
    out("Wrote key file: " + resolved);
    out("Public key: " + keyFile.publicKey);
    out("Keep this file private. It holds the private key.");
  }
  return 0;
}

async function commandRun(rest, out, err) {
  const parsed = parseCommandArgs(rest, { values: ["--key", "--out", "--prev"] });
  requirePositionals(parsed, 1, "run");
  const jobPath = parsed.positionals[0];
  const keyPath = requireValue(parsed, "--key");
  const outPath = requireValue(parsed, "--out");

  const key = await loadKeyFile(path.resolve(keyPath), { requirePrivate: true });
  if (key.demo) err("warning: " + key.warning);

  let prev = null;
  if (parsed.values["--prev"] !== undefined) {
    const previous = await readReceiptFile(parsed.values["--prev"], "previous receipt");
    prev = await verifyPreviousForLink(previous, key.publicKey);
  }

  const receipt = await runJobFile({ jobPath, key, prev });
  const resolved = await writeJsonFile(outPath, receipt);
  out(formatRunReport(receipt));
  out("receipt: " + resolved);
  return receipt.complete ? 0 : 2;
}

async function commandVerify(rest, out) {
  const parsed = parseCommandArgs(rest, { values: ["--pub", "--prev"] });
  requirePositionals(parsed, 1, "verify");

  const receipt = await readReceiptFile(parsed.positionals[0], "receipt");
  let publicKey = null;
  if (parsed.values["--pub"] !== undefined) {
    const key = await loadKeyFile(path.resolve(parsed.values["--pub"]), { requirePrivate: false });
    publicKey = key.publicKey;
  }
  let previous = null;
  if (parsed.values["--prev"] !== undefined) {
    previous = await readReceiptFile(parsed.values["--prev"], "previous receipt");
  }

  const report = await verifyReceipt(receipt, { publicKey, previous });
  out(formatVerifyReport(report, receipt));
  return report.ok ? 0 : 2;
}

async function commandShow(rest, out) {
  const parsed = parseCommandArgs(rest, {});
  requirePositionals(parsed, 1, "show");
  const receipt = await readReceiptFile(parsed.positionals[0], "receipt");
  out(formatShow(receipt));
  return 0;
}

/**
 * Run the CLI. Returns the process exit code.
 * io can carry stdout and stderr streams for tests.
 */
export async function runCli(argv, io = {}) {
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  const out = (text = "") => stdout.write(text + "\n");
  const err = (text = "") => stderr.write(text + "\n");

  try {
    if (argv.length === 0) throw new UsageError("No command given");
    if (argv[0] === "--help" || argv[0] === "-h") {
      out(USAGE);
      return 0;
    }
    if (argv[0] === "--version") {
      out("zeroproof " + CLI_VERSION);
      return 0;
    }
    if (argv[0].startsWith("-")) throw new UsageError("Unknown option: " + argv[0]);

    const command = argv[0];
    const rest = argv.slice(1);
    if (rest.length === 1 && (rest[0] === "--help" || rest[0] === "-h")) {
      out(USAGE);
      return 0;
    }

    switch (command) {
      case "keygen":
        return await commandKeygen(rest, out, err);
      case "run":
        return await commandRun(rest, out, err);
      case "verify":
        return await commandVerify(rest, out);
      case "show":
        return await commandShow(rest, out);
      default:
        throw new UsageError("Unknown command: " + command);
    }
  } catch (error) {
    if (error instanceof UsageError) {
      err("error: " + error.message);
      err("Run 'zeroproof --help' for usage.");
      return 1;
    }
    if (error instanceof ZeroProofError) {
      err("error: " + error.message);
      return 1;
    }
    err("error: internal error: " + (error && error.message ? error.message : String(error)));
    if (process.env.ZEROPROOF_DEBUG === "1" && error && error.stack) err(error.stack);
    return 1;
  }
}

export { USAGE, CLI_VERSION };
