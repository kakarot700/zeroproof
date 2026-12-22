import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, statSync } from "node:fs";
import { mkdir, readFile } from "node:fs/promises";
import path from "node:path";
import { ROOT, firstLine, tempDir, writeText } from "../test-utils/helpers.js";

function dedent(lines) {
  const nonEmpty = lines.filter((line) => line.trim() !== "");
  if (nonEmpty.length === 0) return "";
  const indent = Math.min(...nonEmpty.map((line) => line.match(/^ */)[0].length));
  return lines
    .map((line) => (line.trim() === "" ? "" : line.slice(indent)))
    .join("\n")
    .replace(/\n+$/, "");
}

function extractRunBlocks(yaml) {
  const lines = yaml.split(/\r?\n/);
  const blocks = [];
  let index = 0;
  while (index < lines.length) {
    const match = /^(\s*)run:\s*\|\s*$/.exec(lines[index]);
    if (!match) {
      index += 1;
      continue;
    }
    const runIndent = match[1].length;
    const body = [];
    index += 1;
    while (index < lines.length) {
      const line = lines[index];
      if (line.trim() === "") {
        body.push("");
        index += 1;
        continue;
      }
      const indent = line.match(/^ */)[0].length;
      if (indent <= runIndent) break;
      body.push(line);
      index += 1;
    }
    while (body.length > 0 && body[body.length - 1] === "") body.pop();
    blocks.push(dedent(body));
  }
  return blocks;
}

function bashSyntax(script) {
  return spawnSync("bash", ["-n"], { input: script, encoding: "utf8" });
}

function inputSection(inputs, name) {
  const pattern = new RegExp("^  " + name + ":\\n([\\s\\S]*?)(?=^  \\S|(?![\\s\\S]))", "m");
  const match = inputs.match(pattern);
  return match ? match[1] : "";
}

function runProcess(command, args, options = {}) {
  return spawnSync(command, args, {
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
    ...options
  });
}

test("the shared core and its browser copy are byte-identical", async () => {
  const source = await readFile(path.join(ROOT, "src", "core.js"));
  const browser = await readFile(path.join(ROOT, "site", "zeroproof-core.js"));
  assert.ok(source.equals(browser), "site/zeroproof-core.js must match src/core.js; run npm run sync:core");

  const sourceText = source.toString("utf8");
  assert.match(sourceText, /const MAX_CHECKS = 1000;/);
  assert.match(sourceText, /const MAX_RECEIPT_BYTES = 1048576;/);
  assert.match(sourceText, /const MAX_KEY_FILE_BYTES = 16384;/);
  assert.ok(sourceText.includes("a3e"));
  assert.ok(sourceText.includes("d54a309ccfea7d09677be56db8ec3c8fc3a12160a905740f821c9517ee067a3e"));

  const canonical = await readFile(path.join(ROOT, "src", "canonical.js"), "utf8");
  assert.ok(canonical.includes('import "./core.js";'));
  assert.doesNotMatch(canonical, /\.\.\/site/);
  assert.match(canonical, /export const MAX_CHECKS = core\.MAX_CHECKS;/);

  const syncScript = await readFile(path.join(ROOT, "scripts", "sync-core.mjs"), "utf8");
  assert.ok(syncScript.includes("src"));
  assert.ok(syncScript.includes("zeroproof-core.js"));
});

test("package metadata and files match the release contract", async () => {
  const pkg = JSON.parse(await readFile(path.join(ROOT, "package.json"), "utf8"));
  assert.equal(pkg.name, "zeroproof");
  assert.equal(pkg.version, "0.1.0");
  assert.equal(typeof pkg.description, "string");
  assert.ok(pkg.description.length > 20);
  assert.equal(pkg.license, "MIT");
  assert.equal(pkg.type, "module");
  assert.equal(pkg.author, "Kakarot <sy3089682@gmail.com>");
  assert.equal(pkg.homepage, "https://github.com/kakarot700/zeroproof#readme");
  assert.deepEqual(pkg.repository, {
    type: "git",
    url: "git+https://github.com/kakarot700/zeroproof.git"
  });
  assert.deepEqual(pkg.bugs, {
    url: "https://github.com/kakarot700/zeroproof/issues",
    email: "sy3089682@gmail.com"
  });
  assert.deepEqual(pkg.bin, { zeroproof: "bin/zeroproof.js" });
  assert.deepEqual(pkg.exports, { ".": "./src/index.js", "./package.json": "./package.json" });
  assert.deepEqual(pkg.files, ["bin", "src", "docs", "README.md", "LICENSE"]);
  assert.deepEqual(pkg.engines, { node: ">=24" });
  assert.equal(pkg.scripts.test, "node --test");
  assert.ok(pkg.scripts["demo:site"]);
  assert.ok(pkg.scripts["sync:core"]);
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.devDependencies, undefined);
  assert.equal(pkg.optionalDependencies, undefined);
  assert.equal(pkg.peerDependencies, undefined);
  assert.ok(Array.isArray(pkg.keywords));
  for (const word of ["zeroproof", "receipt", "ed25519", "verification", "cli"]) {
    assert.ok(pkg.keywords.includes(word), "missing keyword: " + word);
  }

  const binPath = path.join(ROOT, "bin", "zeroproof.js");
  assert.equal(existsSync(binPath), true);
  assert.match(await readFile(binPath, "utf8"), /^#!\/usr\/bin\/env node\n/);
  if (process.platform !== "win32") {
    assert.ok((statSync(binPath).mode & 0o111) !== 0, "bin/zeroproof.js must be executable");
  }
});

test("docs cover launch requirements and keep the format vector unchanged", async () => {
  const readme = await readFile(path.join(ROOT, "README.md"), "utf8");
  for (const heading of [
    "## The problem, in three lines",
    "## What it does not prove",
    "## Install",
    "## 60-second quickstart",
    "## CLI reference",
    "## Library",
    "## GitHub Action",
    "## Contributing",
    "## License"
  ]) {
    assert.ok(readme.includes(heading), "README is missing: " + heading);
  }
  for (const required of [
    "**A zero needs proof.**",
    "npm install zeroproof",
    "npx zeroproof@0.1.0 --help",
    "npm install github:kakarot700/zeroproof#v0.1.0",
    "git clone https://github.com/kakarot700/zeroproof.git",
    "zeroproof keygen --out key.json",
    "zeroproof run job.mjs --key key.json --out receipt.json",
    "zeroproof verify receipt.json --pub key.json",
    "zeroproof show receipt.json",
    "uses: kakarot700/zeroproof@v0.1.0",
    "https://zeroproof-1e4.pages.dev",
    "docs/SPEC.md",
    "docs/CI.md",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "LICENSE",
    "import {",
    "canonicalize",
    "hashReceipt",
    "signReceipt",
    "verifyReceipt",
    "runJob",
    "keygen",
    "loadKey",
    "saveKey",
    "hashEvidence",
    "hashBytes"
  ]) {
    assert.ok(readme.includes(required), "README is missing: " + required);
  }
  assert.match(readme, /does not prove the job was honest/i);

  const changelog = await readFile(path.join(ROOT, "CHANGELOG.md"), "utf8");
  assert.match(changelog, /^## 0\.1\.0 - 2026-12-22$/m);
  for (const term of ["keygen", "run", "verify", "show", "action", "atomic", "0600", "1 MiB", "16 KiB", "1000"]) {
    assert.ok(changelog.toLowerCase().includes(term.toLowerCase()), "CHANGELOG is missing: " + term);
  }

  const contributing = await readFile(path.join(ROOT, "CONTRIBUTING.md"), "utf8");
  assert.ok(contributing.includes("npm test"));
  assert.ok(contributing.includes("npm run sync:core"));
  assert.ok(contributing.includes("npm pack --dry-run"));
  assert.ok(contributing.includes("docs/SPEC.md"));

  const security = await readFile(path.join(ROOT, "SECURITY.md"), "utf8");
  assert.ok(security.includes("sy3089682@gmail.com"));
  assert.match(security, /honesty of the job/i);
  assert.match(security, /integrity of the record/i);
  assert.match(security, /privately/i);
  assert.match(security, /Do not open a public issue/i);

  const conduct = await readFile(path.join(ROOT, "CODE_OF_CONDUCT.md"), "utf8");
  assert.ok(conduct.includes("sy3089682@gmail.com"));
  assert.match(conduct, /respectful/i);

  const ciDoc = await readFile(path.join(ROOT, "docs", "CI.md"), "utf8");
  for (const required of [
    "uses: kakarot700/zeroproof@v0.1.0",
    "job: jobs/daily-check.mjs",
    "key: ${{ runner.temp }}/zeroproof-key.json",
    "out: receipt.json",
    "ZEROPROOF_KEY_JSON",
    "secrets.ZEROPROOF_KEY_JSON",
    "umask 077",
    "actions/upload-artifact@v4",
    "if: always()",
    "prev",
    "pub",
    "one-run"
  ]) {
    assert.ok(ciDoc.includes(required), "docs/CI.md is missing: " + required);
  }

  const spec = await readFile(path.join(ROOT, "docs", "SPEC.md"), "utf8");
  assert.match(spec, /^Version: `zeroproof\/0\.1`$/m);
  assert.match(spec, /^## 11\. Reference verifier limits$/m);
  for (const term of ["MAX_CHECKS", "MAX_RECEIPT_BYTES", "MAX_KEY_FILE_BYTES", "1048576", "16384", "atomic", "exit `1`"]) {
    assert.ok(spec.includes(term), "docs/SPEC.md is missing: " + term);
  }
  assert.ok(spec.includes("d54a309ccfea7d09677be56db8ec3c8fc3a12160a905740f821c9517ee067a3e"));
});

test("action.yml is a composite action whose shell script parses", async () => {
  const action = await readFile(path.join(ROOT, "action.yml"), "utf8");
  assert.equal(action.includes("\t"), false, "action.yml must not contain tabs");
  assert.match(action, /^name: .+$/m);
  assert.match(action, /^description: .+$/m);
  assert.match(action, /^author: .+$/m);
  assert.match(action, /^branding:\n(?:  .+\n)+/m);

  const inputsMatch = action.match(/^inputs:\n([\s\S]*?)^runs:/m);
  assert.ok(inputsMatch, "action.yml must have inputs and runs");
  const inputs = inputsMatch[1];
  for (const name of ["job", "key", "out", "prev", "pub"]) {
    assert.match(inputs, new RegExp("^  " + name + ":\\s*$", "m"), "missing input: " + name);
  }
  assert.match(inputSection(inputs, "job"), /required: true/);
  assert.match(inputSection(inputs, "key"), /required: false/);
  assert.match(inputSection(inputs, "out"), /default: zeroproof-receipt\.json/);
  assert.match(inputSection(inputs, "prev"), /required: false/);
  assert.match(inputSection(inputs, "pub"), /required: false/);
  assert.match(inputSection(inputs, "job"), /description: .+/);

  assert.match(action, /^runs:\n  using: composite$/m);
  assert.match(action, /^      shell: bash$/m);
  for (const expression of [
    "${{ github.action_path }}",
    "${{ inputs.job }}",
    "${{ inputs.key }}",
    "${{ inputs.out }}",
    "${{ inputs.prev }}",
    "${{ inputs.pub }}"
  ]) {
    assert.ok(action.includes(expression), "action.yml is missing: " + expression);
  }

  const blocks = extractRunBlocks(action);
  assert.equal(blocks.length, 1, "action.yml should have one run block");
  const script = blocks[0];
  const syntax = bashSyntax(script);
  assert.equal(syntax.status, 0, "action.yml shell syntax error: " + syntax.stderr);

  for (const expected of [
    "set -euo pipefail",
    "bin/zeroproof.js",
    'node "${CLI}" --version',
    "keygen --out \"${KEY}\"",
    "run_args=(run \"${ZEROPROOF_JOB}\" --key \"${KEY}\" --out \"${ZEROPROOF_OUT}\")",
    "verify_args=(verify \"${ZEROPROOF_OUT}\" --pub \"${ZEROPROOF_PUB:-${KEY}}\")",
    "run_args+=(--prev \"${ZEROPROOF_PREV}\")",
    "verify_args+=(--prev \"${ZEROPROOF_PREV}\")",
    'exit "${run_code}"',
    'exit "${code}"',
    'echo "::error::zeroproof: the receipt is incomplete or failed verification'
  ]) {
    assert.ok(script.includes(expected), "action shell script is missing: " + expected);
  }
  assert.match(script, /if \[ "\$\{run_code\}" -ne 0 \] \|\| \[ "\$\{verify_code\}" -ne 0 \]; then/);
  assert.match(script, /echo "::error::zeroproof: input 'job' is required"/);
  assert.match(script, /RUNNER_TEMP/);
  assert.doesNotMatch(script, /privateKey/);
  assert.doesNotMatch(script, /set -x/);
});

test("CI workflow tests Node.js 24 on push and pull_request and runs the action", async () => {
  const ci = await readFile(path.join(ROOT, ".github", "workflows", "ci.yml"), "utf8");
  assert.equal(ci.includes("\t"), false, "ci.yml must not contain tabs");
  assert.match(ci, /^name: CI$/m);
  assert.match(ci, /^permissions:\n  contents: read$/m);

  const triggers = ci.match(/^on:\n([\s\S]*?)^permissions:/m);
  assert.ok(triggers, "ci.yml must have an on block before permissions");
  assert.match(triggers[1], /^  push:\s*$/m);
  assert.match(triggers[1], /^  pull_request:\s*$/m);
  assert.match(triggers[1], /^  workflow_dispatch:\s*$/m);

  assert.ok(ci.includes("uses: actions/checkout@v4"));
  assert.ok(ci.includes("uses: actions/setup-node@v4"));
  assert.ok(ci.includes("run: npm test"));
  assert.ok(ci.includes("uses: ./"));
  assert.ok(ci.includes("job: ${{ runner.temp }}/ci-job.mjs"));
  assert.ok(ci.includes("out: ${{ runner.temp }}/ci-receipt.json"));
  assert.deepEqual(
    [...ci.matchAll(/node-version:\s*"?(\d+)/g)].map((match) => match[1]),
    ["24", "24"]
  );

  const blocks = extractRunBlocks(ci);
  assert.ok(blocks.length >= 1, "ci.yml should have at least one run block");
  for (const block of blocks) {
    const syntax = bashSyntax(block);
    assert.equal(syntax.status, 0, "ci.yml shell syntax error: " + syntax.stderr);
  }
});

test("the website has launch metadata, install commands and social assets", async () => {
  const siteDir = path.join(ROOT, "site");
  const html = await readFile(path.join(siteDir, "index.html"), "utf8");
  const notFound = await readFile(path.join(siteDir, "404.html"), "utf8");
  const css = await readFile(path.join(siteDir, "styles.css"), "utf8");
  const allowedLink = (url) =>
    url.startsWith("https://github.com/kakarot700/zeroproof") || url.startsWith("https://zeroproof-1e4.pages.dev");

  for (const [name, text] of [["index.html", html], ["404.html", notFound]]) {
    assert.doesNotMatch(text, /\bsrc\s*=\s*["']https?:\/\//i, name + " must not load external scripts or images");
    for (const match of text.matchAll(/\bhref\s*=\s*["'](https?:\/\/[^"']+)["']/gi)) {
      assert.ok(allowedLink(match[1]), name + " has an unexpected external link: " + match[1]);
    }
    assert.match(text, /<meta name="viewport" content="width=device-width, initial-scale=1">/);
    assert.match(text, /href="favicon\.svg"/);
    assert.match(text, /href="styles\.css"/);
  }
  assert.doesNotMatch(css, /@import|url\(\s*["']?https?:/i);
  assert.doesNotMatch(css, /fonts\.googleapis|cdn\./i);

  assert.match(html, /<link rel="canonical" href="https:\/\/zeroproof-1e4\.pages\.dev\/">/);
  for (const tag of [
    '<meta property="og:type" content="website">',
    '<meta property="og:site_name" content="ZeroProof">',
    '<meta property="og:title" content="ZeroProof — A zero needs proof.">',
    '<meta property="og:url" content="https://zeroproof-1e4.pages.dev/">',
    '<meta property="og:image" content="https://zeroproof-1e4.pages.dev/og.png">',
    '<meta property="og:image:type" content="image/png">',
    '<meta property="og:image:width" content="1200">',
    '<meta property="og:image:height" content="630">',
    '<meta name="twitter:card" content="summary_large_image">',
    '<meta name="twitter:image" content="https://zeroproof-1e4.pages.dev/og.png">',
    '<meta name="robots" content="index,follow">'
  ]) {
    assert.ok(html.includes(tag), "index.html is missing: " + tag);
  }

  for (const id of ["demo", "verifier", "how", "install", "cli", "spec", "limits"]) {
    assert.ok(html.includes('id="' + id + '"'), "index.html is missing section: " + id);
  }
  assert.ok(html.includes('<h1>A zero<br>needs <span class="hero-accent">proof.</span></h1>'));
  for (const required of [
    "npm install zeroproof",
    "npx zeroproof@0.1.0 --help",
    "npm install github:kakarot700/zeroproof#v0.1.0",
    "git clone https://github.com/kakarot700/zeroproof.git",
    "node bin/zeroproof.js --version",
    "zeroproof keygen --out key.json",
    "zeroproof verify receipt.json --pub key.json",
    "MIT License",
    'href="https://github.com/kakarot700/zeroproof"',
    'href="https://zeroproof-1e4.pages.dev/"',
    'class="site-footer"',
    "Receipts prove the integrity of the record, not the honesty of the job."
  ]) {
    assert.ok(html.includes(required), "index.html is missing: " + required);
  }

  const scriptSrcs = [...html.matchAll(/<script[^>]*\bsrc="([^"]+)"/g)].map((match) => match[1]);
  assert.deepEqual(scriptSrcs, ["zeroproof-core.js", "demo-data.js", "app.js"]);
  const stylesheets = [...html.matchAll(/<link[^>]*rel="stylesheet"[^>]*href="([^"]+)"/g)].map((match) => match[1]);
  assert.deepEqual(stylesheets, ["styles.css"]);

  assert.ok(notFound.includes("<title>Page not found — ZeroProof</title>"));
  assert.ok(notFound.includes('<meta name="robots" content="noindex">'));
  assert.ok(notFound.includes('href="index.html"'));
  assert.ok(notFound.includes("Back to ZeroProof"));

  const png = await readFile(path.join(siteDir, "og.png"));
  assert.equal(png.subarray(0, 8).toString("hex"), "89504e470d0a1a0a", "og.png must be a PNG");
  assert.equal(png.readUInt32BE(16), 1200);
  assert.equal(png.readUInt32BE(20), 630);
  assert.ok(png.length > 10000, "og.png looks empty");
  assert.ok(png.length < 1024 * 1024, "og.png should stay small");
  const ogSvg = await readFile(path.join(siteDir, "og.svg"), "utf8");
  assert.ok(ogSvg.includes('width="1200" height="630"'));
  assert.ok(ogSvg.includes("proof."));
  assert.ok(ogSvg.includes("INCOMPLETE"));
  assert.doesNotMatch(ogSvg, /href=/);

  const robots = await readFile(path.join(siteDir, "robots.txt"), "utf8");
  assert.match(robots, /^User-agent: \*$/m);
  assert.match(robots, /^Allow: \/$/m);
  assert.ok(robots.includes("Sitemap: https://zeroproof-1e4.pages.dev/sitemap.xml"));

  const sitemap = await readFile(path.join(siteDir, "sitemap.xml"), "utf8");
  assert.ok(sitemap.includes("<loc>https://zeroproof-1e4.pages.dev/</loc>"));

  const headers = await readFile(path.join(siteDir, "_headers"), "utf8");
  assert.equal(headers.includes("\t"), false);
  assert.ok(headers.includes("X-Content-Type-Options: nosniff"));
  assert.ok(headers.includes("X-Frame-Options: DENY"));
  assert.ok(headers.includes("Referrer-Policy: strict-origin-when-cross-origin"));
  assert.ok(headers.includes("Content-Security-Policy: default-src 'self'"));
  assert.ok(headers.includes("Cache-Control: public, max-age=3600"));
  assert.match(headers, /^\/\*/m);
  assert.match(headers, /^\/\*\.png$/m);
});

test("npm pack contains only runtime files and installs offline in a clean folder", async (t) => {
  const dir = await tempDir(t, "zeroproof-pack-");
  const packDir = path.join(dir, "pack");
  await mkdir(packDir);

  const pack = runProcess("npm", ["pack", "--json", "--pack-destination", packDir], { cwd: ROOT });
  assert.equal(pack.status, 0, "npm pack failed: " + pack.stdout + pack.stderr);
  let packed;
  try {
    packed = JSON.parse(pack.stdout);
  } catch (error) {
    assert.fail("npm pack --json did not return JSON: " + pack.stdout + " / " + error.message);
  }
  assert.ok(Array.isArray(packed) && packed.length === 1);
  const info = packed[0];
  assert.equal(info.name, "zeroproof");
  assert.equal(info.version, "0.1.0");
  const tarball = path.join(packDir, info.filename);
  assert.equal(existsSync(tarball), true);

  const files = info.files.map((file) => file.path).sort();
  const isAllowed = (file) =>
    file === "package.json" ||
    file === "README.md" ||
    file === "LICENSE" ||
    file.startsWith("bin/") ||
    file.startsWith("src/") ||
    file.startsWith("docs/");
  for (const file of files) {
    assert.ok(isAllowed(file), "unexpected file in the npm tarball: " + file);
  }
  for (const file of [
    "package.json",
    "README.md",
    "LICENSE",
    "bin/zeroproof.js",
    "src/index.js",
    "src/core.js",
    "src/canonical.js",
    "src/cli.js",
    "src/crypto.js",
    "src/receipt.js",
    "src/recorder.js",
    "src/run.js",
    "src/errors.js",
    "src/fs-atomic.js",
    "docs/SPEC.md",
    "docs/CI.md"
  ]) {
    assert.ok(files.includes(file), "npm tarball is missing: " + file);
  }
  assert.equal(files.some((file) => file === "action.yml"), false);
  assert.equal(files.some((file) => /^(test|tests|site|examples|scripts|\.github)\//.test(file)), false);
  assert.equal(files.some((file) => /demo-key|\.test\./.test(file)), false);
  assert.equal(JSON.stringify(info.files).includes("demo-key.json"), false);
  assert.equal(files.some((file) => /\.tmp-/.test(file)), false);

  // Install the tarball offline into a clean folder.
  const consumer = path.join(dir, "consumer");
  await mkdir(consumer);
  await writeText(
    path.join(consumer, "package.json"),
    JSON.stringify({ name: "zeroproof-consumer", private: true, type: "module" }, null, 2) + "\n"
  );
  const install = runProcess(
    "npm",
    ["install", "--offline", "--no-audit", "--no-fund", "--ignore-scripts", tarball],
    { cwd: consumer, timeout: 90000 }
  );
  assert.equal(install.status, 0, "offline tarball install failed: " + install.stdout + install.stderr);

  const installedRoot = path.join(consumer, "node_modules", "zeroproof");
  const installedPkg = JSON.parse(await readFile(path.join(installedRoot, "package.json"), "utf8"));
  assert.equal(installedPkg.version, "0.1.0");
  assert.equal(existsSync(path.join(installedRoot, "examples")), false);
  assert.equal(existsSync(path.join(installedRoot, "test")), false);
  assert.equal(existsSync(path.join(installedRoot, "site")), false);

  // Exercise the installed CLI: keygen, run, verify, show.
  await writeText(path.join(consumer, "job.mjs"), `export default async function (recorder) {
  recorder.expect("alpha", "beta");
  recorder.ok("alpha", { count: 0, note: "alpha is empty" });
  recorder.ok("beta", { count: 1, note: "one item" });
}
`);
  const cli = path.join(installedRoot, "bin", "zeroproof.js");
  const cliRun = (...args) => runProcess(process.execPath, [cli, ...args], { cwd: consumer });

  const keygenResult = cliRun("keygen", "--out", "key.json");
  assert.equal(keygenResult.status, 0, keygenResult.stderr);
  assert.match(keygenResult.stdout, /Wrote key file:/);
  const keyFile = JSON.parse(await readFile(path.join(consumer, "key.json"), "utf8"));
  assert.equal(keyFile.demo, false);
  assert.equal((keygenResult.stdout + keygenResult.stderr).includes(keyFile.privateKey), false);

  const runResult = cliRun("run", "job.mjs", "--key", "key.json", "--out", "receipt.json");
  assert.equal(runResult.status, 0, runResult.stdout + runResult.stderr);
  assert.equal(firstLine(runResult.stdout), "COMPLETE");

  const verifyResult = cliRun("verify", "receipt.json", "--pub", "key.json");
  assert.equal(verifyResult.status, 0, verifyResult.stdout + verifyResult.stderr);
  assert.equal(firstLine(verifyResult.stdout), "COMPLETE");
  assert.match(verifyResult.stdout, /signature: valid \(trusted key\)/);

  const showResult = cliRun("show", "receipt.json");
  assert.equal(showResult.status, 0, showResult.stdout + showResult.stderr);
  assert.match(showResult.stdout, /^ZeroProof receipt zeroproof\/0\.1$/m);
  assert.match(showResult.stdout, /^complete: yes$/m);
  assert.match(showResult.stdout, /^Signature not checked\. Run: zeroproof verify/m);

  const npxVersion = runProcess("npx", ["--no-install", "zeroproof", "--version"], { cwd: consumer });
  assert.equal(npxVersion.status, 0, npxVersion.stdout + npxVersion.stderr);
  assert.equal(npxVersion.stdout.trim(), "zeroproof 0.1.0");

  // Import the installed package in a consumer module and use the public API.
  await writeText(path.join(consumer, "consumer.mjs"), `import { readFile } from "node:fs/promises";
import {
  canonicalize,
  hashBytes,
  hashEvidence,
  hashReceipt,
  keygen,
  loadKey,
  runJob,
  saveKey,
  signReceipt,
  verifyReceipt
} from "zeroproof";

const key = keygen();
if (key.demo !== false) throw new Error("keygen demo flag");
await saveKey("lib-key.json", key);
const loaded = await loadKey("lib-key.json", { requirePrivate: true });
const fileHash = await hashEvidence("job.mjs");
if (fileHash !== hashBytes(await readFile("job.mjs"))) throw new Error("hashEvidence mismatch");
const receipt = await runJob({
  key: loaded,
  jobId: "consumer-job",
  job: async (recorder) => {
    recorder.expect("one");
    recorder.ok("one", { count: 0, note: "zero", evidenceHash: fileHash });
  }
});
const report = await verifyReceipt(receipt, { publicKey: key.publicKey });
if (!report.ok) throw new Error("consumer receipt did not verify: " + report.issues.join("; "));
const manual = signReceipt({
  job: "manual",
  expected: ["x"],
  checks: [{ id: "x", status: "ok", count: 0, note: "manual" }]
}, loaded);
const manualReport = await verifyReceipt(manual, { publicKey: loaded });
if (!manualReport.ok) throw new Error("manual receipt did not verify");
const hash = await hashReceipt(manual);
if (!/^[0-9a-f]{64}$/.test(hash)) throw new Error("bad receipt hash");
console.log(JSON.stringify({ ok: report.ok, manualOk: manualReport.ok, canonical: canonicalize({ b: 1, a: 2 }), hash }));
`);
  const consumerRun = runProcess(process.execPath, ["consumer.mjs"], { cwd: consumer });
  assert.equal(consumerRun.status, 0, consumerRun.stdout + consumerRun.stderr);
  const output = JSON.parse(consumerRun.stdout.trim().split(/\r?\n/).pop());
  assert.equal(output.ok, true);
  assert.equal(output.manualOk, true);
  assert.equal(output.canonical, '{"a":2,"b":1}');
  assert.match(output.hash, /^[0-9a-f]{64}$/);
});
