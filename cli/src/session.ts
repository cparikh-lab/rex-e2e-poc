import { utf8 } from "./bytes.js";
import { buildAad, open, seal } from "./crypto/aead.js";
import type { SessionKeys } from "./crypto/kdf.js";
import {
  DIR_LAPTOP_TO_PHONE,
  DIR_PHONE_TO_LAPTOP,
  TYPE_DATA,
  decodeFrame,
  encodeData,
} from "./protocol.js";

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
    readonly sessionId: Buffer,
    private readonly keys: SessionKeys,
  ) {}

  encrypt(plaintext: string | Uint8Array): Buffer {
    this.sendSeq += 1n;
    const direction = this.sendDirection();
    const key = this.sendKey();
    const aad = buildAad(this.sessionId, direction, this.sendSeq);
    const payload = typeof plaintext === "string" ? utf8(plaintext) : plaintext;
    const sealed = seal(key, payload, aad);
    return encodeData({
      sessionId: this.sessionId,
      direction,
      sequence: this.sendSeq,
      nonce: sealed.nonce,
      ciphertext: sealed.ciphertext,
      tag: sealed.tag,
    });
  }

  decrypt(frameBytes: Uint8Array): string {
    const frame = decodeFrame(frameBytes);
    if (frame.type !== TYPE_DATA) {
      throw new AuthError("expected a data frame");
    }
    if (!frame.sessionId.equals(this.sessionId)) {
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
      const plaintext = open(
        this.recvKey(),
        {
          nonce: frame.nonce,
          ciphertext: frame.ciphertext,
          tag: frame.tag,
        },
        aad,
      );
      this.recvSeq = frame.sequence;
      return plaintext.toString("utf8");
    } catch {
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

  private sendKey(): Buffer {
    return this.role === "phone" ? this.keys.phoneToLaptop : this.keys.laptopToPhone;
  }

  private recvKey(): Buffer {
    return this.role === "phone" ? this.keys.laptopToPhone : this.keys.phoneToLaptop;
  }
}
