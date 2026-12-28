import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { startRelay } from "../src/relay.js";
import { runWalkthrough } from "../src/walkthrough.js";

describe("blind relay walkthrough", () => {
  it("forwards the git status scenario without seeing plaintext", async () => {
    const relay = await startRelay({
      quiet: true,
      plaintextNeedles: ["git status", "nothing to commit", "working tree clean"],
    });
    try {
      const result = await runWalkthrough(relay, { command: "git status", log: false });
      assert.equal(result.phoneFingerprint, result.laptopFingerprint);
      assert.equal(result.command, "git status");
      assert.match(result.response, /working tree clean/);
      assert.equal(result.relaySawPlaintext, false);
      assert.equal(result.tamperRejected, true);
      assert.equal(
        relay.logs.some((entry) => entry.sawPlaintext),
        false,
      );
      assert.ok(relay.logs.some((entry) => entry.hex.length > 0));
    } finally {
      await relay.close();
    }
  });
});
