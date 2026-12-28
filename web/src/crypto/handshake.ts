import { x25519 } from "@noble/curves/ed25519.js";
import { concatBytes, randomBytes, utf8 } from "./bytes";
import { signMessage, verifySignature, type Identity } from "./identity";
import { deriveSessionKeys, sessionFingerprint, type SessionKeys } from "./kdf";

const PHONE_HS_LABEL = "rex-poc/v1/hs/phone";
const LAPTOP_HS_LABEL = "rex-poc/v1/hs/laptop";

export type EphemeralKeyPair = {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
};

export type HandshakeResult = {
  sessionId: Uint8Array;
  sharedSecret: Uint8Array;
  keys: SessionKeys;
  fingerprint: string;
};

export function generateSessionId(): Uint8Array {
  return randomBytes(16);
}

export function generateEphemeral(): EphemeralKeyPair {
  const keys = x25519.keygen();
  return {
    publicKey: keys.publicKey,
    secretKey: keys.secretKey,
  };
}

export function phoneHandshakeTranscript(
  sessionId: Uint8Array,
  phoneEphemeralPk: Uint8Array,
): Uint8Array {
  return concatBytes(utf8(PHONE_HS_LABEL), sessionId, phoneEphemeralPk);
}

export function laptopHandshakeTranscript(
  sessionId: Uint8Array,
  phoneEphemeralPk: Uint8Array,
  laptopEphemeralPk: Uint8Array,
): Uint8Array {
  return concatBytes(
    utf8(LAPTOP_HS_LABEL),
    sessionId,
    phoneEphemeralPk,
    laptopEphemeralPk,
  );
}

export function signPhoneHandshake(
  identity: Identity,
  sessionId: Uint8Array,
  phoneEphemeralPk: Uint8Array,
): Uint8Array {
  return signMessage(identity, phoneHandshakeTranscript(sessionId, phoneEphemeralPk));
}

export function signLaptopHandshake(
  identity: Identity,
  sessionId: Uint8Array,
  phoneEphemeralPk: Uint8Array,
  laptopEphemeralPk: Uint8Array,
): Uint8Array {
  return signMessage(
    identity,
    laptopHandshakeTranscript(sessionId, phoneEphemeralPk, laptopEphemeralPk),
  );
}

export function verifyPhoneHandshake(
  phoneIdentityPk: Uint8Array,
  sessionId: Uint8Array,
  phoneEphemeralPk: Uint8Array,
  signature: Uint8Array,
): boolean {
  return verifySignature(
    phoneIdentityPk,
    phoneHandshakeTranscript(sessionId, phoneEphemeralPk),
    signature,
  );
}

export function verifyLaptopHandshake(
  laptopIdentityPk: Uint8Array,
  sessionId: Uint8Array,
  phoneEphemeralPk: Uint8Array,
  laptopEphemeralPk: Uint8Array,
  signature: Uint8Array,
): boolean {
  return verifySignature(
    laptopIdentityPk,
    laptopHandshakeTranscript(sessionId, phoneEphemeralPk, laptopEphemeralPk),
    signature,
  );
}

export async function completeHandshake(
  localEphemeral: EphemeralKeyPair,
  peerEphemeralPk: Uint8Array,
  sessionId: Uint8Array,
): Promise<HandshakeResult> {
  const sharedSecret = x25519.getSharedSecret(
    localEphemeral.secretKey,
    peerEphemeralPk,
  );
  if (sharedSecret.length !== 32 || sharedSecret.every((byte) => byte === 0)) {
    throw new Error("X25519 produced an invalid shared secret");
  }
  const keys = await deriveSessionKeys(sharedSecret, sessionId);
  return {
    sessionId,
    sharedSecret,
    keys,
    fingerprint: await sessionFingerprint(keys),
  };
}
