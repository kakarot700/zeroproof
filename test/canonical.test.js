import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import vm from "node:vm";
import { spawnSync } from "node:child_process";
import core from "../src/canonical.js";
import { canonicalize, canonicalizeReceipt, compareCodePoints } from "../src/index.js";

const ROOT = path.resolve(import.meta.dirname, "..");
const vector = JSON.parse(await readFile(path.join(ROOT, "test", "vectors", "canonical.json"), "utf8"));

function sha256(text) {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

test("fixed canonical vector agrees in the shared core", () => {
  assert.deepEqual(core.CANONICAL_VECTOR.input, vector.input);
  assert.equal(core.CANONICAL_VECTOR.canonical, vector.canonical);
  assert.equal(core.CANONICAL_VECTOR.sha256, vector.sha256);

  const canonical = canonicalize(vector.input);
  assert.equal(canonical, vector.canonical);
  assert.equal(sha256(canonical), vector.sha256);
  assert.equal(sha256("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});

test("docs/SPEC.md contains the same fixed canonical test vector", async () => {
  const spec = await readFile(path.join(ROOT, "docs", "SPEC.md"), "utf8");
  const start = spec.indexOf("### Fixed canonical test vector");
  assert.ok(start >= 0, "SPEC.md should have the fixed vector section");
  const blocks = [...spec.slice(start).matchAll(/```(\w+)\n([\s\S]*?)\n```/g)];
  const jsonBlock = blocks.find((block) => block[1] === "json");
  const textBlocks = blocks.filter((block) => block[1] === "text");
  assert.ok(jsonBlock, "SPEC.md should contain the vector input as JSON");
  assert.ok(textBlocks.length >= 2, "SPEC.md should contain the canonical JSON and its hash");
  assert.deepEqual(JSON.parse(jsonBlock[2]), vector.input);
  assert.equal(textBlocks[0][2], vector.canonical);
  assert.equal(textBlocks[1][2], vector.sha256);
});

test("the browser core file runs as a plain script and agrees with the vector", async () => {
  const code = await readFile(path.join(ROOT, "site", "zeroproof-core.js"), "utf8");
  const sandbox = {};
  vm.createContext(sandbox);
  vm.runInContext(code, sandbox, { filename: "zeroproof-core.js" });
  assert.equal(typeof sandbox.ZeroProofCore, "object");
  assert.equal(
    vm.runInContext("ZeroProofCore.canonicalize(JSON.parse(" + JSON.stringify(JSON.stringify(vector.input)) + "))", sandbox),
    vector.canonical
  );
  assert.equal(sandbox.ZeroProofCore.CANONICAL_VECTOR.sha256, vector.sha256);
  assert.equal(vm.runInContext("ZeroProofCore.canonicalize({ b: 1, a: 2 })", sandbox), '{"a":2,"b":1}');
});

test("Python reference canonicalization agrees with the fixed vector", (t) => {
  const script = [
    "import sys, json, hashlib",
    "value = json.load(sys.stdin)",
    "canonical = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)",
    "data = canonical.encode('utf-8')",
    "print(json.dumps({'canonical': canonical, 'sha256': hashlib.sha256(data).hexdigest(), 'hex': data.hex()}))"
  ].join("\n");
  const result = spawnSync("python3", ["-c", script], {
    input: JSON.stringify(vector.input),
    encoding: "utf8"
  });
  if (result.error && result.error.code === "ENOENT") {
    t.skip("python3 is not installed");
    return;
  }
  assert.equal(result.status, 0, result.stderr);
  const python = JSON.parse(result.stdout);
  assert.equal(python.canonical, vector.canonical);
  assert.equal(python.sha256, vector.sha256);
  assert.equal(python.hex, Buffer.from(vector.canonical, "utf8").toString("hex"));
});

test("keys sort by Unicode code point, including astral characters", () => {
  assert.ok(compareCodePoints("\u{10000}", "\uE000") > 0);
  assert.ok(compareCodePoints("\uE000", "\u{10000}") < 0);
  const value = { "\u{10000}": 1, "\uE000": 2, "é": 4, "a": 3 };
  // JavaScript's default sort would put U+10000 before U+E000 because its
  // UTF-16 lead surrogate is below U+E000. Canonical order must not.
  assert.equal(canonicalize(value), '{"a":3,"é":4,"\uE000":2,"\u{10000}":1}');
  assert.equal(
    canonicalize(Object.fromEntries(Object.entries(value).reverse())),
    canonicalize(value)
  );
});

test("strings keep non-ASCII and escape only what JSON needs", () => {
  assert.equal(canonicalize("café ☕ 😀 /"), '"café ☕ 😀 /"');
  assert.equal(canonicalize("a\"b\\c\nd\te\rf\bg\fh"), '"a\\"b\\\\c\\nd\\te\\rf\\bg\\fh"');
  assert.equal(canonicalize("\u0000\u0001\u001f"), '"\\u0000\\u0001\\u001f"');
  assert.equal(canonicalize({ "é": ["☕", true, false, null] }), '{"é":["☕",true,false,null]}');
  assert.equal(canonicalize(-0), "0");
  assert.equal(canonicalize(Number.MAX_SAFE_INTEGER), "9007199254740991");
  assert.equal(canonicalize(Number.MIN_SAFE_INTEGER), "-9007199254740991");
});

test("canonical JSON rejects values outside the agreed subset", () => {
  const badValues = [
    1.5,
    -0.1,
    Number.NaN,
    Number.POSITIVE_INFINITY,
    2 ** 53,
    -(2 ** 53),
    undefined,
    () => 1,
    Symbol("x"),
    1n,
    new Date()
  ];
  for (const value of badValues) {
    assert.throws(() => canonicalize(value), TypeError, "should reject " + String(value));
  }
  assert.throws(() => canonicalize({ a: undefined }), TypeError);
  assert.throws(() => canonicalize([1, undefined]), TypeError);
  assert.throws(() => canonicalize("\uD800"), TypeError);
  assert.throws(() => canonicalize("\uDC00"), TypeError);
  assert.throws(() => canonicalize("\uD83D\uDE00\uD800"), TypeError);
  assert.throws(() => canonicalize({ "\uD800": 1 }), TypeError);
  const circular = {};
  circular.self = circular;
  assert.throws(() => canonicalize(circular), TypeError);
});

test("receipt canonicalization removes only the signature field", () => {
  const receipt = {
    v: "zeroproof/0.1",
    job: "j",
    runId: "r",
    createdAt: "2026-12-22T00:00:00.000Z",
    expected: ["a"],
    checks: [{ id: "a", status: "ok", count: 0, note: "", evidenceHash: null }],
    complete: true,
    prev: null,
    signature: "ignored",
    publicKey: "key"
  };
  const withoutSignature = { ...receipt };
  delete withoutSignature.signature;
  assert.equal(canonicalizeReceipt(receipt), canonicalize(withoutSignature));
  assert.equal(canonicalizeReceipt({ ...receipt, signature: "other" }), canonicalizeReceipt(receipt));
  const reordered = Object.fromEntries(Object.entries(withoutSignature).reverse());
  assert.equal(canonicalizeReceipt(reordered), canonicalizeReceipt(receipt));
  assert.throws(() => canonicalizeReceipt([]), TypeError);
});
