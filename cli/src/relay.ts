import net, { type Socket } from "node:net";
import { containsUtf8, toHex } from "./bytes.js";
import { FrameReader, writeLengthPrefixed } from "./framing.js";
import {
  ROLE_LAPTOP,
  ROLE_PHONE,
  isDataFrame,
  tamperDataFrame,
} from "./protocol.js";

export type RelayLog = {
  from: "phone" | "laptop";
  to: "phone" | "laptop";
  bytes: number;
  hex: string;
  tampered: boolean;
  sawPlaintext: boolean;
};

export type RelayOptions = {
  host?: string;
  port?: number;
  tamper?: boolean;
  quiet?: boolean;
  plaintextNeedles?: string[];
  onLog?: (entry: RelayLog) => void;
};

export type RunningRelay = {
  host: string;
  port: number;
  logs: RelayLog[];
  setTamper: (enabled: boolean) => void;
  close: () => Promise<void>;
};

export async function startRelay(options: RelayOptions = {}): Promise<RunningRelay> {
  const host = options.host ?? "127.0.0.1";
  const logs: RelayLog[] = [];
  let tamper = Boolean(options.tamper);
  const peers: { phone?: Socket; laptop?: Socket } = {};

  const server = net.createServer((socket) => {
    const reader = new FrameReader(socket);
    void handleClient(socket, reader);
  });

  async function handleClient(socket: Socket, reader: FrameReader): Promise<void> {
    try {
      const hello = await reader.read();
      if (hello.length !== 1 || (hello[0] !== ROLE_PHONE && hello[0] !== ROLE_LAPTOP)) {
        socket.destroy();
        return;
      }
      const role = hello[0] === ROLE_PHONE ? "phone" : "laptop";
      if (peers[role]) {
        socket.destroy();
        return;
      }
      peers[role] = socket;
      writeLengthPrefixed(socket, Buffer.from([0x01]));
      if (!options.quiet) {
        console.log(`[relay] ${role} connected`);
      }

      socket.on("close", () => {
        if (peers[role] === socket) {
          delete peers[role];
        }
      });

      while (!socket.destroyed) {
        const frame = await reader.read();
        const targetRole = role === "phone" ? "laptop" : "phone";
        const target = peers[targetRole];
        if (!target || target.destroyed) {
          if (!options.quiet) {
            console.log(`[relay] drop ${role} frame: ${targetRole} is not connected`);
          }
          continue;
        }

        let outbound = frame;
        let tampered = false;
        if (tamper && isDataFrame(frame)) {
          outbound = tamperDataFrame(frame);
          tampered = true;
        }

        const needles = options.plaintextNeedles ?? [];
        const sawPlaintext = needles.some((needle) => containsUtf8(outbound, needle));
        const entry: RelayLog = {
          from: role,
          to: targetRole,
          bytes: outbound.length,
          hex: toHex(outbound),
          tampered,
          sawPlaintext,
        };
        logs.push(entry);
        options.onLog?.(entry);

        if (!options.quiet) {
          const flag = tampered ? " TAMPERED" : "";
          console.log(
            `[relay] ${role} -> ${targetRole}  ${outbound.length} bytes${flag}`,
          );
          console.log(`[relay] hex ${entry.hex}`);
          if (sawPlaintext) {
            console.log("[relay] WARNING: plaintext needle found in forwarded bytes");
          } else if (needles.length > 0) {
            console.log("[relay] plaintext scan: no command or output text in this packet");
          }
        }

        writeLengthPrefixed(target, outbound);
      }
    } catch {
      socket.destroy();
    }
  }

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port ?? 0, host, () => resolve());
  });

  const address = server.address();
  if (!address || typeof address === "string") {
    throw new Error("relay failed to bind");
  }

  return {
    host,
    port: address.port,
    logs,
    setTamper(enabled: boolean) {
      tamper = enabled;
    },
    close() {
      peers.phone?.destroy();
      peers.laptop?.destroy();
      return new Promise((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
    },
  };
}
