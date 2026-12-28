import { createHash, hkdfSync } from "node:crypto";
import { concatBytes, utf8 } from "../bytes.js";

export const INFO_PHONE_TO_LAPTOP = "rex-poc/v1 phone-to-laptop";
export const INFO_LAPTOP_TO_PHONE = "rex-poc/v1 laptop-to-phone";

export type SessionKeys = {
  phoneToLaptop: Buffer;
  laptopToPhone: Buffer;
};

export function deriveSessionKeys(
  sharedSecret: Uint8Array,
  sessionId: Uint8Array,
): SessionKeys {
  if (sharedSecret.length !== 32) {
    throw new Error("X25519 shared secret must be 32 bytes");
  }
  if (sessionId.length !== 16) {
    throw new Error("session id must be 16 bytes");
  }

  return {
    phoneToLaptop: hkdfSha256(sharedSecret, sessionId, INFO_PHONE_TO_LAPTOP),
    laptopToPhone: hkdfSha256(sharedSecret, sessionId, INFO_LAPTOP_TO_PHONE),
  };
}

export function sessionFingerprint(keys: SessionKeys): string {
  const digest = createHash("sha256")
    .update(concatBytes(keys.phoneToLaptop, keys.laptopToPhone))
    .digest();
  return digest.subarray(0, 8).toString("hex");
}

function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: string,
): Buffer {
  return Buffer.from(hkdfSync("sha256", ikm, salt, utf8(info), 32));
}
