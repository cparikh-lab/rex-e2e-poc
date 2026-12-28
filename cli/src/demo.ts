import { startRelay } from "./relay.js";
import { runWalkthrough } from "./walkthrough.js";

async function main(): Promise<void> {
  console.log("Rex E2E encryption POC");
  console.log("Phone (cellular)  <->  Blind relay (public internet)  <->  Laptop (work VPN)");
  console.log("");

  const relay = await startRelay({
    plaintextNeedles: ["git status", "git diff --stat", "nothing to commit", "working tree clean"],
  });

  try {
    const result = await runWalkthrough(relay, { command: "git status", log: true });

    console.log("6. Summary");
    console.log(`   Session fingerprints match: ${result.phoneFingerprint === result.laptopFingerprint}`);
    console.log(`   Relay saw command plaintext: ${result.relaySawPlaintext}`);
    console.log(`   Tamper rejected by laptop: ${result.tamperRejected}`);
    console.log("");

    if (
      result.phoneFingerprint !== result.laptopFingerprint ||
      result.relaySawPlaintext ||
      !result.tamperRejected ||
      result.command !== "git status" ||
      !result.response.includes("working tree clean")
    ) {
      throw new Error("demo checks failed");
    }

    console.log("Demo complete. The relay forwarded ciphertext only.");
  } finally {
    await relay.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
