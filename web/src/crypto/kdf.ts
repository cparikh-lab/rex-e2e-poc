import { asBufferSource, concatBytes, toHex, utf8 } from "./bytes";

export const INFO_PHONE_TO_LAPTOP = "rex-poc/v1 phone-to-laptop";
export const INFO_LAPTOP_TO_PHONE = "rex-poc/v1 laptop-to-phone";

export type SessionKeys = {
  phoneToLaptop: Uint8Array;
  laptopToPhone: Uint8Array;
};

export async function deriveSessionKeys(
  sharedSecret: Uint8Array,
  sessionId: Uint8Array,
): Promise<SessionKeys> {
  if (sharedSecret.length !== 32) {
    throw new Error("X25519 shared secret must be 32 bytes");
  }
  if (sessionId.length !== 16) {
    throw new Error("session id must be 16 bytes");
  }
  return {
    phoneToLaptop: await hkdfSha256(sharedSecret, sessionId, INFO_PHONE_TO_LAPTOP),
    laptopToPhone: await hkdfSha256(sharedSecret, sessionId, INFO_LAPTOP_TO_PHONE),
  };
}

export async function sessionFingerprint(keys: SessionKeys): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    asBufferSource(concatBytes(keys.phoneToLaptop, keys.laptopToPhone)),
  );
  return toHex(new Uint8Array(digest).subarray(0, 8));
}

async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: string,
): Promise<Uint8Array> {
  const baseKey = await crypto.subtle.importKey("raw", asBufferSource(ikm), "HKDF", false, [
    "deriveBits",
  ]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: asBufferSource(salt),
      info: asBufferSource(utf8(info)),
    },
    baseKey,
    256,
  );
  return new Uint8Array(bits);
}
