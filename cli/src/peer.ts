import net, { type Socket } from "node:net";
import { FrameReader, writeLengthPrefixed } from "./framing.js";
import { ROLE_LAPTOP, ROLE_PHONE } from "./protocol.js";

export class RelayPeer {
  private constructor(
    readonly role: "phone" | "laptop",
    private readonly socket: Socket,
    private readonly reader: FrameReader,
  ) {}

  static connect(
    host: string,
    port: number,
    role: "phone" | "laptop",
  ): Promise<RelayPeer> {
    return new Promise((resolve, reject) => {
      const socket = net.connect({ host, port }, () => {
        const reader = new FrameReader(socket);
        const hello = Buffer.from([role === "phone" ? ROLE_PHONE : ROLE_LAPTOP]);
        writeLengthPrefixed(socket, hello);
        void (async () => {
          const ack = await reader.read();
          if (ack.length !== 1 || ack[0] !== 0x01) {
            throw new Error("relay did not acknowledge registration");
          }
          resolve(new RelayPeer(role, socket, reader));
        })().catch(reject);
      });
      socket.once("error", reject);
    });
  }

  send(frame: Uint8Array): void {
    writeLengthPrefixed(this.socket, frame);
  }

  receive(): Promise<Buffer> {
    return this.reader.read();
  }

  close(): void {
    this.socket.end();
    this.socket.destroy();
  }
}
