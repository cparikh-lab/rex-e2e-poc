import type { Socket } from "node:net";

const MAX_FRAME = 1024 * 1024;

type Waiter = {
  resolve: (frame: Buffer) => void;
  reject: (err: Error) => void;
};

export function writeLengthPrefixed(socket: Socket, payload: Uint8Array): void {
  const body = Buffer.from(payload);
  const header = Buffer.alloc(4);
  header.writeUInt32BE(body.length);
  socket.write(Buffer.concat([header, body]));
}

export class FrameReader {
  private buffer = Buffer.alloc(0);
  private readonly queue: Buffer[] = [];
  private readonly waiters: Waiter[] = [];
  private error: Error | null = null;

  constructor(socket: Socket) {
    socket.on("data", (chunk: Buffer) => this.push(chunk));
    socket.on("error", (err) => this.fail(err));
    socket.on("close", () => this.fail(new Error("socket closed")));
  }

  read(): Promise<Buffer> {
    if (this.queue.length > 0) {
      return Promise.resolve(this.queue.shift()!);
    }
    if (this.error) {
      return Promise.reject(this.error);
    }
    return new Promise((resolve, reject) => {
      this.waiters.push({ resolve, reject });
    });
  }

  private push(chunk: Buffer): void {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    while (this.buffer.length >= 4) {
      const length = this.buffer.readUInt32BE(0);
      if (length > MAX_FRAME) {
        this.fail(new Error("frame exceeds maximum size"));
        return;
      }
      if (this.buffer.length < 4 + length) {
        return;
      }
      const frame = Buffer.from(this.buffer.subarray(4, 4 + length));
      this.buffer = this.buffer.subarray(4 + length);
      this.deliver(frame);
    }
  }

  private deliver(frame: Buffer): void {
    const waiter = this.waiters.shift();
    if (waiter) {
      waiter.resolve(frame);
    } else {
      this.queue.push(frame);
    }
  }

  private fail(err: Error): void {
    if (this.error) return;
    this.error = err;
    while (this.waiters.length > 0) {
      this.waiters.shift()?.reject(err);
    }
  }
}
