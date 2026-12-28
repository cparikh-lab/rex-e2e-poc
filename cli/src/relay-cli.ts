import { startRelay } from "./relay.js";

function parseArgs(argv: string[]): { port: number; tamper: boolean } {
  let port = 9418;
  let tamper = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--tamper") {
      tamper = true;
    } else if (arg === "--port") {
      const value = Number(argv[i + 1]);
      if (!Number.isInteger(value) || value <= 0) {
        throw new Error("--port requires a positive integer");
      }
      port = value;
      i += 1;
    }
  }
  return { port, tamper };
}

async function main(): Promise<void> {
  const { port, tamper } = parseArgs(process.argv.slice(2));
  const relay = await startRelay({
    port,
    tamper,
    plaintextNeedles: ["git status", "git diff --stat", "pytest -q"],
  });
  console.log(`Blind relay listening on ${relay.host}:${relay.port}`);
  console.log(`Tamper mode: ${tamper ? "on" : "off"}`);
  console.log("The relay forwards opaque frames and never holds session keys.");
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
