import { buildAad, open, seal } from "./aead";
import { fromUtf8, utf8 } from "./bytes";
import type { SessionKeys } from "./kdf";
import {
  DIR_LAPTOP_TO_PHONE,
  DIR_PHONE_TO_LAPTOP,
  TYPE_DATA,
  decodeFrame,
  encodeData,
} from "./protocol";

export class AuthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AuthError";
  }
}

export class SecureSession {
  private sendSeq = 0n;
  private recvSeq = 0n;

  constructor(
    readonly role: "phone" | "laptop",
    readonly sessionId: Uint8Array,
    private readonly keys: SessionKeys,
  ) {}

  async encrypt(plaintext: string): Promise<Uint8Array> {
    this.sendSeq += 1n;
    const direction = this.sendDirection();
    const aad = buildAad(this.sessionId, direction, this.sendSeq);
    const sealed = await seal(this.sendKey(), utf8(plaintext), aad);
    return encodeData({
      sessionId: this.sessionId,
      direction,
      sequence: this.sendSeq,
      nonce: sealed.nonce,
      ciphertext: sealed.ciphertext,
      tag: sealed.tag,
    });
  }

  async decrypt(frameBytes: Uint8Array): Promise<string> {
    const frame = decodeFrame(frameBytes);
    if (frame.type !== TYPE_DATA) {
      throw new AuthError("expected a data frame");
    }
    if (!equalSession(frame.sessionId, this.sessionId)) {
      throw new AuthError("session id mismatch");
    }
    if (frame.direction !== this.recvDirection()) {
      throw new AuthError("direction mismatch");
    }
    if (frame.sequence <= this.recvSeq) {
      throw new AuthError(
        `replay or reorder rejected: sequence ${frame.sequence} is not greater than ${this.recvSeq}`,
      );
    }

    const aad = buildAad(this.sessionId, frame.direction, frame.sequence);
    try {
      const plaintext = await open(
        this.recvKey(),
        {
          nonce: frame.nonce,
          ciphertext: frame.ciphertext,
          tag: frame.tag,
        },
        aad,
      );
      this.recvSeq = frame.sequence;
      return fromUtf8(plaintext);
    } catch (err) {
      if (err instanceof AuthError) throw err;
      throw new AuthError(
        "AES-256-GCM authentication failed: ciphertext, tag, or AAD was altered",
      );
    }
  }

  private sendDirection(): number {
    return this.role === "phone" ? DIR_PHONE_TO_LAPTOP : DIR_LAPTOP_TO_PHONE;
  }

  private recvDirection(): number {
    return this.role === "phone" ? DIR_LAPTOP_TO_PHONE : DIR_PHONE_TO_LAPTOP;
  }

  private sendKey(): Uint8Array {
    return this.role === "phone" ? this.keys.phoneToLaptop : this.keys.laptopToPhone;
  }

  private recvKey(): Uint8Array {
    return this.role === "phone" ? this.keys.laptopToPhone : this.keys.phoneToLaptop;
  }
}

function equalSession(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i];
  return diff === 0;
}
