/* ZeroProof website: live demo and in-browser receipt verifier. */
(function () {
  "use strict";

  const core = globalThis.ZeroProofCore;
  const demo = globalThis.ZeroProofDemo;
  const subtle = globalThis.crypto && globalThis.crypto.subtle ? globalThis.crypto.subtle : null;
  const textEncoder = new TextEncoder();

  const EMPTY_ICON = '<span class="result-empty-icon" aria-hidden="true"><svg viewBox="0 0 24 24" width="26" height="26"><path d="M12 2.5 4.5 5.5v6c0 4.6 3.1 8.2 7.5 10 4.4-1.8 7.5-5.4 7.5-10v-6L12 2.5Z" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><path d="M12 8v4.5M12 15.6v.2" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"/></svg></span>';

  function esc(value) {
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function parseJsonText(text) {
    return JSON.parse(text.replace(/^\uFEFF/, ""));
  }

  function bytesToHex(bytes) {
    let out = "";
    for (let i = 0; i < bytes.length; i += 1) out += bytes[i].toString(16).padStart(2, "0");
    return out;
  }

  function base64ToBytes(base64) {
    const binary = globalThis.atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
    return bytes;
  }

  async function sha256Hex(text) {
    if (!subtle) throw new Error("WebCrypto is not available in this browser");
    const digest = await subtle.digest("SHA-256", textEncoder.encode(text));
    return bytesToHex(new Uint8Array(digest));
  }

  async function verifySignature(publicKeyBase64, signatureBase64, text) {
    if (!subtle) throw new Error("WebCrypto is not available in this browser");
    const key = await subtle.importKey(
      "raw",
      base64ToBytes(publicKeyBase64),
      { name: "Ed25519" },
      false,
      ["verify"]
    );
    return subtle.verify(
      { name: "Ed25519" },
      key,
      base64ToBytes(signatureBase64),
      textEncoder.encode(text)
    );
  }

  function verifyInBrowser(receipt, options) {
    const settings = options || {};
    return core.verifyReceipt(receipt, {
      trustedPublicKey: settings.trustedPublicKey == null ? null : settings.trustedPublicKey,
      previousReceipt: settings.previousReceipt == null ? null : settings.previousReceipt,
      verifySignature,
      sha256Hex
    });
  }

  function demoEntry(runKey) {
    if (!demo || !demo.receipts) return null;
    return demo.receipts[runKey] || null;
  }

  /* ---------------------------------------------------------------
   * Live demo
   * --------------------------------------------------------------- */

  const demoTabs = Array.from(document.querySelectorAll(".run-tab"));
  const demoPanel = document.getElementById("demo-panel");
  const demoPromises = new Map();
  let demoRenderToken = 0;
  let activeRun = "a";

  function setTabVerdict(runKey, verdict) {
    const tab = document.getElementById("demo-tab-" + runKey);
    if (tab) tab.setAttribute("data-verdict", verdict);
  }

  function renderDemoMessage(title, text, isError) {
    demoPanel.innerHTML =
      '<div class="demo-state' + (isError ? " is-error" : "") + '">' +
      "<h3>" + esc(title) + "</h3><p>" + esc(text) + "</p></div>";
  }

  function getDemoReport(runKey) {
    if (demoPromises.has(runKey)) return demoPromises.get(runKey);
    const promise = (async function () {
      const entry = demoEntry(runKey);
      if (!entry) throw new Error("The demo data has no run named " + runKey + ".");
      const report = await verifyInBrowser(entry.receipt, { trustedPublicKey: demo.publicKey });
      setTabVerdict(runKey, report.verdict);
      return report;
    })().catch(function (error) {
      demoPromises.delete(runKey);
      throw error;
    });
    demoPromises.set(runKey, promise);
    return promise;
  }

  function buildDemoHtml(runKey, report) {
    const entry = demoEntry(runKey);
    const receipt = entry.receipt;
    const analysis = report.analysis;
    const complete = report.complete;

    let verdictLine;
    let verdictDetail;
    const failedRows = analysis.checkRows.filter(function (row) { return row.status === "failed"; });
    const failedText = failedRows.map(function (row) {
      return row.note ? row.id + " \u2014 " + row.note : row.id;
    }).join("; ");

    if (complete) {
      verdictLine = "0 new, checked and empty.";
      verdictDetail = "All " + analysis.expected.length +
        " expected sources finished ok. Each one reported 0 new mentions.";
    } else if (analysis.failed.length > 0) {
      verdictLine = "0 new does not count.";
      verdictDetail = "Failed source: " + failedText + ". The other " + analysis.okCount +
        " of " + analysis.expected.length +
        " expected sources returned 0 new mentions, but the run is not complete.";
    } else if (analysis.missing.length > 0) {
      verdictLine = "0 new does not count.";
      verdictDetail = "Missing checks: " + analysis.missing.join(", ") +
        ". The run is not complete.";
    } else if (analysis.skipped.length > 0) {
      verdictLine = "0 new does not count.";
      verdictDetail = "Skipped checks: " + analysis.skipped.join(", ") +
        ". The run is not complete.";
    } else {
      verdictLine = "0 new does not count.";
      verdictDetail = report.valid
        ? "The receipt is validly signed, but the run is not complete."
        : "This receipt failed verification. It is not proof of a complete run.";
    }

    const signatureChip = report.signature.valid
      ? (report.signature.trust === "pinned"
        ? "Signature valid \u00b7 checked against the demo public key"
        : "Signature valid \u00b7 self-signed, key not pinned")
      : "Signature invalid \u00b7 " + report.signature.reason;

    const rows = analysis.checkRows.map(function (row) {
      const status = row.status || "failed";
      const rowClass = status === "failed" ? "row-problem" : (status === "skipped" ? "row-skipped" : "");
      const count = row.count === null ? "\u2014" : String(row.count);
      const hash = row.evidenceHash
        ? '<code title="' + esc(row.evidenceHash) + '">' + esc(row.evidenceHash.slice(0, 12)) + "\u2026</code>"
        : "\u2014";
      return '<tr class="' + rowClass + '">' +
        '<td class="source-cell">' + esc(row.id) + "</td>" +
        '<td><span class="status-pill status-' + esc(status) + '">' + esc(status) + "</span></td>" +
        '<td class="num">' + esc(count) + "</td>" +
        '<td class="note-cell">' + esc(row.note || "\u2014") + "</td>" +
        '<td class="hash-cell">' + hash + "</td>" +
        "</tr>";
    }).join("");

    const checksCountClass = complete ? "is-complete" : "is-incomplete";
    const json = JSON.stringify(receipt, null, 2);

    return '<div class="demo-grid">' +
      '<article class="verdict-card ' + (complete ? "is-complete" : "is-incomplete") +
        '" aria-label="Verdict for ' + esc(entry.label) + '">' +
        '<p class="verdict-kicker">Verdict \u00b7 ' + esc(entry.label) + "</p>" +
        '<div class="verdict-badge">' + esc(report.verdict) + "</div>" +
        '<p class="verdict-line">' + esc(verdictLine) + "</p>" +
        '<p class="verdict-detail">' + esc(verdictDetail) + "</p>" +
        '<p class="verdict-chip">' + esc(signatureChip) + "</p>" +
      "</article>" +
      '<article class="checks-card">' +
        '<div class="checks-head"><h3>Checks in this receipt</h3>' +
          '<span class="checks-count ' + checksCountClass + '">' + analysis.okCount + " of " +
          analysis.expected.length + " ok</span></div>" +
        '<div class="table-wrap"><table class="checks-table">' +
          '<caption class="visually-hidden">Checks in ' + esc(entry.label) + " of the daily mention monitor</caption>" +
          "<thead><tr><th scope=\"col\">Source</th><th scope=\"col\">Check</th>" +
          '<th scope="col">New</th><th scope="col">Note</th><th scope="col">Evidence SHA-256</th></tr></thead>' +
          "<tbody>" + rows + "</tbody></table></div>" +
        '<details class="receipt-raw"><summary>Inspect receipt JSON</summary>' +
          '<dl class="meta-grid">' +
            "<div><dt>Job</dt><dd>" + esc(receipt.job) + "</dd></div>" +
            "<div><dt>Run ID</dt><dd>" + esc(receipt.runId) + "</dd></div>" +
            "<div><dt>Created</dt><dd>" + esc(receipt.createdAt) + "</dd></div>" +
            "<div><dt>Prev</dt><dd>" + esc(receipt.prev === null ? "null" : receipt.prev) + "</dd></div>" +
            "<div><dt>Version</dt><dd>" + esc(receipt.v) + "</dd></div>" +
            "<div><dt>Public key</dt><dd>" + esc(receipt.publicKey) + "</dd></div>" +
          "</dl>" +
          '<pre class="raw-json" tabindex="0"><code>' + esc(json) + "</code></pre>" +
        "</details>" +
      "</article>" +
    "</div>" +
    '<p class="demo-note">Checked in your browser with WebCrypto against the demo public key <code>' +
      esc(demo.publicKey) + "</code>. " + esc(demo.keyNotice) + "</p>";
  }

  async function renderDemoPanel(runKey) {
    const token = ++demoRenderToken;
    renderDemoMessage("Checking the receipt\u2026", "The browser is checking the signature and the checks for this run.", false);
    try {
      const report = await getDemoReport(runKey);
      if (token !== demoRenderToken) return;
      demoPanel.innerHTML = buildDemoHtml(runKey, report);
    } catch (error) {
      if (token !== demoRenderToken) return;
      renderDemoMessage(
        "The demo receipt could not be verified.",
        error && error.message ? error.message : String(error),
        true
      );
    }
  }

  function selectDemoRun(runKey) {
    if (!demoEntry(runKey)) return;
    activeRun = runKey;
    demoTabs.forEach(function (tab) {
      tab.setAttribute("aria-pressed", String(tab.dataset.run === runKey));
    });
    renderDemoPanel(runKey);
  }

  function setupDemo() {
    demoTabs.forEach(function (tab) {
      tab.addEventListener("click", function () {
        if (tab.dataset.run !== activeRun) selectDemoRun(tab.dataset.run);
      });
    });
    selectDemoRun("a");
    // Check Run B in the background so its tab can show its verdict early.
    getDemoReport("b").catch(function () { /* shown when Run B is selected */ });
  }

  /* ---------------------------------------------------------------
   * Verifier
   * --------------------------------------------------------------- */

  const verifyForm = document.getElementById("verify-form");
  const receiptInput = document.getElementById("receipt-input");
  const receiptFile = document.getElementById("receipt-file");
  const trustedInput = document.getElementById("trusted-key");
  const previousInput = document.getElementById("previous-input");
  const previousBox = document.getElementById("previous-box");
  const verifyButton = document.getElementById("verify-button");
  const verifyMessage = document.getElementById("verify-message");
  const verifyResult = document.getElementById("verify-result");
  const loadDemoA = document.getElementById("load-demo-a");
  const loadDemoB = document.getElementById("load-demo-b");
  const useDemoKey = document.getElementById("use-demo-key");
  const useReceiptKey = document.getElementById("use-receipt-key");
  const clearKey = document.getElementById("clear-key");

  let verifyToken = 0;

  function setFormMessage(text, kind) {
    verifyMessage.textContent = text || "";
    verifyMessage.dataset.kind = kind || "info";
    verifyMessage.hidden = !text;
  }

  function renderVerifyPlaceholder(text) {
    verifyResult.innerHTML =
      '<div class="result-empty">' + EMPTY_ICON +
      "<h3>No verdict yet</h3><p>" + esc(text) + "</p></div>";
  }

  function setVerifyBusy(busy) {
    verifyButton.disabled = busy;
    verifyButton.textContent = busy ? "Verifying\u2026" : "Verify receipt";
    verifyResult.setAttribute("aria-busy", busy ? "true" : "false");
  }

  function factHtml(label, value, kind, detail) {
    return '<div class="fact"><dt>' + esc(label) + '</dt><dd class="fact-value' +
      (kind ? " is-" + kind : "") + '">' + esc(value) +
      (detail ? '<span class="fact-detail">' + esc(detail) + "</span>" : "") +
      "</dd></div>";
  }

  function listFact(label, ids, nonEmptyKind, explanation) {
    if (ids.length === 0) return factHtml(label, "none", "muted", "");
    return factHtml(label, ids.join(", "), nonEmptyKind, explanation || "");
  }

  function buildVerifyResultHtml(report) {
    const analysis = report.analysis;
    const complete = report.complete;
    const sig = report.signature;
    const chain = report.chain;

    let summary;
    const signedAndChained = report.signature.valid && report.chain.ok;
    if (complete) {
      summary = "All " + analysis.expected.length +
        " expected checks ran once and finished ok. The signed record is intact.";
    } else if (report.valid) {
      summary = "The receipt is intact and validly signed, but the run is not complete. Its result does not count as full coverage.";
    } else if (report.signature.valid && !report.chain.checked &&
        analysis.formatErrors.length === 0 && analysis.completeAgrees) {
      summary = "The signature is valid, but the prev chain is not checked yet. Supply the previous receipt to finish verification.";
    } else if (signedAndChained) {
      summary = "The receipt is signed, but it is not valid: the format or the complete flag has a problem. See the problems below.";
    } else {
      summary = "This receipt failed verification. It is not proof of a complete run.";
    }

    let signatureDetail;
    if (sig.valid) {
      signatureDetail = sig.trust === "pinned"
        ? "with the trusted key you supplied."
        : "with the key inside the receipt. That key is not pinned.";
    } else {
      signatureDetail = sig.reason || "The signature could not be checked.";
    }

    const facts = [];
    facts.push(factHtml("Signature", sig.valid ? "valid" : "invalid", sig.valid ? "valid" : "invalid", signatureDetail));

    if (chain.ok) {
      facts.push(factHtml("Chain", "ok", "valid", chain.reason));
    } else if (!chain.checked) {
      facts.push(factHtml("Chain", "not checked", "warn", chain.reason));
    } else {
      facts.push(factHtml("Chain", "invalid", "invalid", chain.reason));
    }

    const allOk = analysis.expected.length > 0 && analysis.okCount === analysis.expected.length;
    facts.push(factHtml(
      "Checks",
      analysis.okCount + " of " + analysis.expected.length + " expected checks ok",
      allOk ? "valid" : "warn",
      analysis.expected.length > 0 ? "Expected: " + analysis.expected.join(", ") : "No valid expected list."
    ));

    if (analysis.expectedComplete === null) {
      facts.push(factHtml("Complete flag", "not checked", "muted", "The expected list or checks list is not valid."));
    } else if (analysis.completeAgrees) {
      facts.push(factHtml("Complete flag", "agrees with the checks", "valid", "complete is " + String(analysis.completeFlag) + "."));
    } else {
      facts.push(factHtml("Complete flag", "does not agree with the checks", "invalid", "complete is " + String(analysis.completeFlag) + " but the checks say " + String(analysis.expectedComplete) + "."));
    }

    facts.push(listFact("Missing checks", analysis.missing, "warn", "Expected, but not reported. A missing check counts as not checked."));
    facts.push(listFact("Failed checks", analysis.failed, "invalid", "These checks reported status failed. They count as not checked."));
    facts.push(listFact("Skipped checks", analysis.skipped, "warn", "These checks reported status skipped. They count as not checked."));

    const problems = report.issues.filter(function (issue) {
      return issue.indexOf("missing checks:") !== 0 &&
        issue.indexOf("failed checks:") !== 0 &&
        issue.indexOf("skipped checks:") !== 0;
    });

    let problemsHtml = "";
    if (problems.length > 0) {
      problemsHtml = '<div class="result-problems"><h3>Problems</h3><ul>' +
        problems.map(function (problem) { return "<li>" + esc(problem) + "</li>"; }).join("") +
        "</ul></div>";
    }

    return '<div class="result-head">' +
        '<div class="verdict-badge ' + (complete ? "is-complete" : "is-incomplete") + '">' +
          esc(report.verdict) + "</div>" +
        '<p class="result-summary">' + esc(summary) + "</p>" +
      "</div>" +
      '<dl class="result-facts">' + facts.join("") + "</dl>" +
      problemsHtml +
      '<p class="result-meta">Checked in this browser with WebCrypto Ed25519 and SHA-256. Nothing was sent anywhere.</p>';
  }

  function renderVerifyResult(report) {
    verifyResult.innerHTML = buildVerifyResultHtml(report);
  }

  /*
   * When a receipt signed by a key other than the demo key arrives and the
   * trusted key field still holds the demo key, use the receipt's key and
   * say so. This keeps "paste any receipt" working without hiding the trust
   * decision: the message says the result is self-signed, not pinned.
   */
  function maybeSwitchToReceiptKey(receipt) {
    if (!core.isPlainObject(receipt) || !core.isPublicKeyB64(receipt.publicKey)) return false;
    if (!demo || !core.isPublicKeyB64(demo.publicKey)) return false;
    const current = trustedInput.value.trim();
    if (current === demo.publicKey && receipt.publicKey !== demo.publicKey) {
      trustedInput.value = receipt.publicKey;
      setFormMessage(
        "This receipt uses a different key than the demo key. The trusted key field now holds the key inside the receipt, so the result is self-signed. Replace it with a key you trust to pin it.",
        "warn"
      );
      return true;
    }
    return false;
  }

  function inspectTypedReceipt() {
    const text = receiptInput.value.trim();
    if (!text) return;
    try {
      maybeSwitchToReceiptKey(parseJsonText(text));
    } catch (error) {
      // Not complete JSON yet. Nothing to switch to.
    }
  }

  async function loadDemoIntoVerifier(runKey) {
    const entry = demoEntry(runKey);
    if (!entry) return;
    receiptInput.value = JSON.stringify(entry.receipt, null, 2);
    trustedInput.value = demo.publicKey;
    previousInput.value = "";
    previousBox.open = false;
    receiptFile.value = "";
    setFormMessage("Loaded " + entry.label + " from the demo (" + entry.summary.toLowerCase() + ").", "info");
    await runVerify();
  }

  async function runVerify() {
    const token = ++verifyToken;
    const raw = receiptInput.value.trim();
    if (!raw) {
      setFormMessage("Paste a receipt JSON or upload a file first.", "error");
      renderVerifyPlaceholder("Paste a receipt JSON or upload a file, then press Verify receipt.");
      return;
    }

    let receipt;
    try {
      receipt = parseJsonText(raw);
    } catch (error) {
      setFormMessage("Receipt is not valid JSON: " + error.message, "error");
      renderVerifyPlaceholder("Fix the receipt JSON, then verify again.");
      return;
    }

    let previous = null;
    const previousRaw = previousInput.value.trim();
    if (previousRaw) {
      try {
        previous = parseJsonText(previousRaw);
      } catch (error) {
        setFormMessage("Previous receipt is not valid JSON: " + error.message, "error");
        renderVerifyPlaceholder("Fix the previous receipt JSON, then verify again.");
        return;
      }
    }

    if (verifyMessage.dataset.kind === "error") setFormMessage("", "info");

    const trusted = trustedInput.value.trim() || null;
    setVerifyBusy(true);

    let report;
    try {
      if (!subtle) throw new Error("WebCrypto is not available in this browser.");
      report = await verifyInBrowser(receipt, {
        trustedPublicKey: trusted,
        previousReceipt: previous
      });
    } catch (error) {
      if (token !== verifyToken) return;
      setVerifyBusy(false);
      setFormMessage(
        "Could not verify the receipt: " + (error && error.message ? error.message : String(error)),
        "error"
      );
      renderVerifyPlaceholder("Verification could not run. See the message next to the Verify button.");
      return;
    }

    if (token !== verifyToken) return;
    setVerifyBusy(false);
    renderVerifyResult(report);
  }

  function setupVerifier() {
    trustedInput.value = demo.publicKey;

    verifyForm.addEventListener("submit", function (event) {
      event.preventDefault();
      runVerify();
    });

    receiptInput.addEventListener("input", inspectTypedReceipt);
    receiptInput.addEventListener("keydown", function (event) {
      if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
        event.preventDefault();
        runVerify();
      }
    });

    trustedInput.addEventListener("change", function () {
      if (receiptInput.value.trim()) runVerify();
    });

    receiptFile.addEventListener("change", async function () {
      const file = receiptFile.files && receiptFile.files[0];
      receiptFile.value = "";
      if (!file) return;
      if (file.size > 2 * 1024 * 1024) {
        setFormMessage("That file is larger than 2 MB. Paste the receipt JSON instead.", "error");
        return;
      }
      let text;
      try {
        text = await file.text();
      } catch (error) {
        setFormMessage("Could not read " + file.name + ": " + error.message, "error");
        return;
      }
      receiptInput.value = text;
      let switched = false;
      try {
        switched = maybeSwitchToReceiptKey(parseJsonText(text));
      } catch (error) {
        // runVerify() will show the JSON error.
      }
      if (!switched) setFormMessage("Loaded " + file.name + ".", "info");
      await runVerify();
    });

    loadDemoA.addEventListener("click", function () { loadDemoIntoVerifier("a"); });
    loadDemoB.addEventListener("click", function () { loadDemoIntoVerifier("b"); });

    useDemoKey.addEventListener("click", function () {
      trustedInput.value = demo.publicKey;
      setFormMessage("Trusted key set to the demo public key.", "info");
      if (receiptInput.value.trim()) runVerify();
    });

    useReceiptKey.addEventListener("click", function () {
      const raw = receiptInput.value.trim();
      if (!raw) {
        setFormMessage("Paste or load a receipt first, then use its key.", "error");
        return;
      }
      let receipt;
      try {
        receipt = parseJsonText(raw);
      } catch (error) {
        setFormMessage("Receipt is not valid JSON: " + error.message, "error");
        return;
      }
      if (!core.isPlainObject(receipt) || !core.isPublicKeyB64(receipt.publicKey)) {
        setFormMessage("This receipt has no valid publicKey to use.", "error");
        return;
      }
      trustedInput.value = receipt.publicKey;
      setFormMessage("Trusted key set to the key inside the receipt. That result is self-signed unless you trust this key.", "info");
      runVerify();
    });

    clearKey.addEventListener("click", function () {
      trustedInput.value = "";
      setFormMessage("Trusted key cleared. Receipts are checked against the key inside them (self-signed).", "info");
      if (receiptInput.value.trim()) runVerify();
    });
  }

  function showUnsupported() {
    const warning = document.getElementById("support-warning");
    if (warning) warning.hidden = false;
    demoTabs.forEach(function (tab) { tab.disabled = true; });
    renderDemoMessage(
      "WebCrypto is not available in this browser.",
      "The live demo cannot verify receipts here. Use a current browser, or use the Node.js CLI.",
      true
    );
    verifyButton.disabled = true;
    verifyResult.innerHTML = '<div class="result-empty">' + EMPTY_ICON +
      "<h3>The verifier cannot run here</h3><p>This browser does not offer WebCrypto with Ed25519. Use a current version of Chrome, Edge, Firefox or Safari. The Node.js CLI verifier still works.</p></div>";
  }

  function init() {
    if (!core || !demo) {
      const warning = document.getElementById("support-warning");
      if (warning) {
        warning.hidden = false;
        warning.querySelector("strong").textContent = "The page scripts did not load.";
        warning.querySelector("span").textContent = "Check that zeroproof-core.js, demo-data.js and app.js are next to index.html.";
      }
      return;
    }
    if (!subtle) {
      showUnsupported();
      return;
    }
    setupDemo();
    setupVerifier();
  }

  init();
})();
