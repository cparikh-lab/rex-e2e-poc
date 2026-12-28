import { asBufferSource, concatBytes, randomBytes, u64be } from "./bytes";

export const NONCE_LENGTH = 12;
export const TAG_LENGTH = 16;

export type SealedFrame = {
  nonce: Uint8Array;
  ciphertext: Uint8Array;
  tag: Uint8Array;
};

export function buildAad(
  sessionId: Uint8Array,
  direction: number,
  sequence: bigint,
): Uint8Array {
  return concatBytes(sessionId, Uint8Array.of(direction), u64be(sequence));
}

export async function seal(
  keyBytes: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
  nonce: Uint8Array = randomBytes(NONCE_LENGTH),
): Promise<SealedFrame> {
  const key = await importAesKey(keyBytes);
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: asBufferSource(nonce),
        additionalData: asBufferSource(aad),
        tagLength: 128,
      },
      key,
      asBufferSource(plaintext),
    ),
  );
  return {
    nonce,
    ciphertext: sealed.subarray(0, sealed.length - TAG_LENGTH),
    tag: sealed.subarray(sealed.length - TAG_LENGTH),
  };
}

export async function open(
  keyBytes: Uint8Array,
  sealed: SealedFrame,
  aad: Uint8Array,
): Promise<Uint8Array> {
  const key = await importAesKey(keyBytes);
  const packed = concatBytes(sealed.ciphertext, sealed.tag);
  const plaintext = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: asBufferSource(sealed.nonce),
      additionalData: asBufferSource(aad),
      tagLength: 128,
    },
    key,
    asBufferSource(packed),
  );
  return new Uint8Array(plaintext);
}

async function importAesKey(keyBytes: Uint8Array): Promise<CryptoKey> {
  if (keyBytes.length !== 32) {
    throw new Error("AES-256-GCM key must be 32 bytes");
  }
  return crypto.subtle.importKey("raw", asBufferSource(keyBytes), "AES-GCM", false, [
    "encrypt",
    "decrypt",
  ]);
}
