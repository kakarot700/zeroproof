import { fileURLToPath } from "node:url";

/*
 * Sample job for the ZeroProof demo: a daily mention monitor.
 *
 * It reads three local evidence files. It does not call the network, so demo
 * runs are repeatable. Set ZEROPROOF_DEMO_FAIL=1 to simulate a timeout for
 * the mastodon source. That makes run A in the website demo.
 *
 * Run a complete demo receipt:
 *   node bin/zeroproof.js run examples/daily-mention-monitor.mjs \
 *     --key examples/demo-key.json --out /tmp/receipt.json
 */

const SOURCES = ["news", "reddit", "mastodon"];

function evidencePath(source) {
  return fileURLToPath(new URL("./evidence/" + source + ".json", import.meta.url));
}

export default async function dailyMentionMonitor(recorder) {
  // Declare every source that must be checked before reporting any result.
  recorder.expect(SOURCES);

  const failedSource = process.env.ZEROPROOF_DEMO_FAIL === "1" ? "mastodon" : null;

  for (const source of SOURCES) {
    if (source === failedSource) {
      recorder.failed(source, { note: "timeout after 10s (no answer)" });
      continue;
    }

    const evidenceHash = await recorder.hashFile(evidencePath(source));
    recorder.ok(source, {
      count: 0,
      note: "0 new mentions",
      evidenceHash
    });
  }
}
