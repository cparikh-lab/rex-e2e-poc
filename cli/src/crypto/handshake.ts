import {
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  randomBytes,
  type KeyObject,
} from "node:crypto";
import { concatBytes, utf8 } from "../bytes.js";
import {
  signMessage,
  verifySignature,
  type Identity,
} from "./identity.js";
import { deriveSessionKeys, sessionFingerprint, type SessionKeys } from "./kdf.js";

const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const PHONE_HS_LABEL = "rex-poc/v1/hs/phone";
const LAPTOP_HS_LABEL = "rex-poc/v1/hs/laptop";

export type EphemeralKeyPair = {
  publicKey: Buffer;
  privateKey: KeyObject;
};

export type HandshakeResult = {
  sessionId: Buffer;
  sharedSecret: Buffer;
  keys: SessionKeys;
  fingerprint: string;
};

export function generateSessionId(): Buffer {
  return randomBytes(16);
}

export function generateEphemeral(): EphemeralKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("x25519");
  return {
    publicKey: rawPublicKey(publicKey),
    privateKey,
  };
}

export function phoneHandshakeTranscript(
  sessionId: Uint8Array,
  phoneEphemeralPk: Uint8Array,
): Buffer {
  return concatBytes(utf8(PHONE_HS_LABEL), sessionId, phoneEphemeralPk);
}

export function laptopHandshakeTranscript(
  sessionId: Uint8Array,
  phoneEphemeralPk: Uint8Array,
  laptopEphemeralPk: Uint8Array,
): Buffer {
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
): Buffer {
  return signMessage(identity, phoneHandshakeTranscript(sessionId, phoneEphemeralPk));
}

export function signLaptopHandshake(
  identity: Identity,
  sessionId: Uint8Array,
  phoneEphemeralPk: Uint8Array,
  laptopEphemeralPk: Uint8Array,
): Buffer {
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

export function completeHandshake(
  localEphemeral: EphemeralKeyPair,
  peerEphemeralPk: Uint8Array,
  sessionId: Uint8Array,
): HandshakeResult {
  const sharedSecret = x25519SharedSecret(localEphemeral.privateKey, peerEphemeralPk);
  const keys = deriveSessionKeys(sharedSecret, sessionId);
  return {
    sessionId: Buffer.from(sessionId),
    sharedSecret,
    keys,
    fingerprint: sessionFingerprint(keys),
  };
}

export function x25519SharedSecret(
  privateKey: KeyObject,
  peerPublicKey: Uint8Array,
): Buffer {
  if (peerPublicKey.length !== 32) {
    throw new Error("X25519 public key must be 32 bytes");
  }
  const peer = createPublicKey({
    key: concatBytes(X25519_SPKI_PREFIX, peerPublicKey),
    format: "der",
    type: "spki",
  });
  const secret = diffieHellman({ privateKey, publicKey: peer });
  if (secret.length !== 32 || secret.every((byte) => byte === 0)) {
    throw new Error("X25519 produced an invalid shared secret");
  }
  return secret;
}

function rawPublicKey(key: KeyObject): Buffer {
  const der = key.export({ type: "spki", format: "der" });
  return Buffer.from(der.subarray(der.length - 32));
}
