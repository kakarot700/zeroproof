import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const BIN = path.join(ROOT, "bin", "zeroproof.js");
export const DEMO_KEY_PATH = path.join(ROOT, "examples", "demo-key.json");
export const DEMO_RECEIPTS_DIR = path.join(ROOT, "examples", "receipts");

export function runCli(args, { cwd = ROOT, env = {} } = {}) {
  const result = spawnSync(process.execPath, [BIN, ...args], {
    cwd,
    encoding: "utf8",
    env: { ...process.env, ...env },
    maxBuffer: 4 * 1024 * 1024
  });
  return {
    code: result.status,
    stdout: result.stdout || "",
    stderr: result.stderr || "",
    error: result.error
  };
}

export async function tempDir(t, prefix = "zeroproof-test-") {
  const dir = await mkdtemp(path.join(os.tmpdir(), prefix));
  t.after(async () => {
    await rm(dir, { recursive: true, force: true });
  });
  return dir;
}

export async function readJsonFile(filePath) {
  return JSON.parse(await readFile(filePath, "utf8"));
}

export async function writeText(filePath, text) {
  await mkdir(path.dirname(filePath), { recursive: true });
  await writeFile(filePath, text, "utf8");
  return filePath;
}

export async function writeJson(filePath, value) {
  return writeText(filePath, JSON.stringify(value, null, 2) + "\n");
}

export async function makeRealKey(dir, name = "key.json") {
  const keyPath = path.join(dir, name);
  const result = runCli(["keygen", "--out", keyPath]);
  assert.equal(result.code, 0, "keygen failed: " + result.stderr);
  return { keyPath, key: await readJsonFile(keyPath) };
}

export function firstLine(text) {
  return text.split(/\r?\n/, 1)[0];
}

export const COMPLETE_JOB = `
export default async function (recorder) {
  recorder.expect("alpha", "beta");
  recorder.ok("alpha", { count: 0, note: "alpha is empty" });
  recorder.ok("beta", { count: 1, note: "one item" });
}
`;

export const INCOMPLETE_JOB = `
export default async function (recorder) {
  recorder.expect("alpha", "beta", "gamma");
  recorder.ok("alpha", { count: 0, note: "alpha is empty" });
  recorder.failed("beta", { note: "timeout after 10s" });
}
`;
