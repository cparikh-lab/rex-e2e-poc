import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { concatBytes, u64be } from "../bytes.js";

export const NONCE_LENGTH = 12;
export const TAG_LENGTH = 16;
export const KEY_LENGTH = 32;

export type SealedFrame = {
  nonce: Buffer;
  ciphertext: Buffer;
  tag: Buffer;
};

export function buildAad(
  sessionId: Uint8Array,
  direction: number,
  sequence: number | bigint,
): Buffer {
  if (sessionId.length !== 16) {
    throw new Error("session id must be 16 bytes");
  }
  if (direction !== 0 && direction !== 1) {
    throw new Error("direction must be 0 or 1");
  }
  return concatBytes(sessionId, Buffer.from([direction]), u64be(sequence));
}

export function seal(
  key: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
  nonce: Uint8Array = randomBytes(NONCE_LENGTH),
): SealedFrame {
  assertKey(key);
  if (nonce.length !== NONCE_LENGTH) {
    throw new Error("AES-256-GCM nonce must be 12 bytes");
  }

  const cipher = createCipheriv("aes-256-gcm", Buffer.from(key), Buffer.from(nonce));
  cipher.setAAD(Buffer.from(aad));
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(plaintext)),
    cipher.final(),
  ]);
  return {
    nonce: Buffer.from(nonce),
    ciphertext,
    tag: cipher.getAuthTag(),
  };
}

export function open(
  key: Uint8Array,
  sealed: SealedFrame,
  aad: Uint8Array,
): Buffer {
  assertKey(key);
  if (sealed.nonce.length !== NONCE_LENGTH) {
    throw new Error("AES-256-GCM nonce must be 12 bytes");
  }
  if (sealed.tag.length !== TAG_LENGTH) {
    throw new Error("AES-256-GCM tag must be 16 bytes");
  }

  const decipher = createDecipheriv(
    "aes-256-gcm",
    Buffer.from(key),
    Buffer.from(sealed.nonce),
  );
  decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(Buffer.from(sealed.tag));
  return Buffer.concat([
    decipher.update(Buffer.from(sealed.ciphertext)),
    decipher.final(),
  ]);
}

function assertKey(key: Uint8Array): void {
  if (key.length !== KEY_LENGTH) {
    throw new Error("AES-256-GCM key must be 32 bytes");
  }
}
