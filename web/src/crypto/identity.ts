import { ed25519 } from "@noble/curves/ed25519.js";

export type Identity = {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
};

export function generateIdentity(): Identity {
  const keys = ed25519.keygen();
  return {
    publicKey: keys.publicKey,
    secretKey: keys.secretKey,
  };
}

export function signMessage(identity: Identity, message: Uint8Array): Uint8Array {
  return ed25519.sign(message, identity.secretKey);
}

export function verifySignature(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  try {
    return ed25519.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}
