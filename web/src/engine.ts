import { buildAad } from "./crypto/aead";
import { containsUtf8, toHex } from "./crypto/bytes";
import {
  completeHandshake,
  generateEphemeral,
  generateSessionId,
  signLaptopHandshake,
  signPhoneHandshake,
  verifyLaptopHandshake,
  verifyPhoneHandshake,
} from "./crypto/handshake";
import { generateIdentity, type Identity } from "./crypto/identity";
import {
  ROLE_LAPTOP,
  ROLE_PHONE,
  TYPE_DATA,
  TYPE_HANDSHAKE,
  decodeFrame,
  encodeData,
  encodeHandshake,
  tamperDataFrame,
  type DataFrame,
} from "./crypto/protocol";
import { AuthError, SecureSession } from "./crypto/session";
import { runSimulatedCommand } from "./terminal";

export type RelaySighting = {
  from: "phone" | "laptop";
  to: "phone" | "laptop";
  kind: "handshake" | "data";
  bytes: number;
  hex: string;
  tampered: boolean;
  replayed: boolean;
  sawPlaintext: boolean;
};

export type HandshakeView = {
  sessionId: string;
  phoneIdentity: string;
  laptopIdentity: string;
  phoneEphemeral: string;
  laptopEphemeral: string;
  phoneSignature: string;
  laptopSignature: string;
  phoneFingerprint: string;
  laptopFingerprint: string;
};

export type FrameView = {
  plaintext: string;
  nonce: string;
  aad: string;
  ciphertext: string;
  tag: string;
  sequence: string;
  direction: string;
  packetHex: string;
};

export type SessionHandle = {
  phoneIdentity: Identity;
  laptopIdentity: Identity;
  phoneSession: SecureSession;
  laptopSession: SecureSession;
  handshake: HandshakeView;
  lastAcceptedPhoneFrame: Uint8Array | null;
};

export async function pairAndHandshake(
  onSighting: (sighting: RelaySighting) => void,
): Promise<SessionHandle> {
  const phoneIdentity = generateIdentity();
  const laptopIdentity = generateIdentity();
  const sessionId = generateSessionId();
  const phoneEph = generateEphemeral();
  const laptopEph = generateEphemeral();

  const phoneSig = signPhoneHandshake(phoneIdentity, sessionId, phoneEph.publicKey);
  const phoneHs = encodeHandshake({
    role: ROLE_PHONE,
    sessionId,
    identityPk: phoneIdentity.publicKey,
    ephemeralPk: phoneEph.publicKey,
    signature: phoneSig,
  });
  const phoneHsAtRelay = observe(phoneHs, "phone", "laptop", false, false, onSighting);
  const phoneFrame = decodeFrame(phoneHsAtRelay);
  if (phoneFrame.type !== TYPE_HANDSHAKE) {
    throw new Error("expected phone handshake");
  }
  if (
    !verifyPhoneHandshake(
      phoneIdentity.publicKey,
      phoneFrame.sessionId,
      phoneFrame.ephemeralPk,
      phoneFrame.signature,
    )
  ) {
    throw new Error("phone handshake signature is invalid");
  }

  const laptopSig = signLaptopHandshake(
    laptopIdentity,
    sessionId,
    phoneEph.publicKey,
    laptopEph.publicKey,
  );
  const laptopHs = encodeHandshake({
    role: ROLE_LAPTOP,
    sessionId,
    identityPk: laptopIdentity.publicKey,
    ephemeralPk: laptopEph.publicKey,
    signature: laptopSig,
  });
  const laptopHsAtRelay = observe(laptopHs, "laptop", "phone", false, false, onSighting);
  const laptopFrame = decodeFrame(laptopHsAtRelay);
  if (laptopFrame.type !== TYPE_HANDSHAKE) {
    throw new Error("expected laptop handshake");
  }
  if (
    !verifyLaptopHandshake(
      laptopIdentity.publicKey,
      sessionId,
      phoneEph.publicKey,
      laptopFrame.ephemeralPk,
      laptopFrame.signature,
    )
  ) {
    throw new Error("laptop handshake signature is invalid");
  }

  const phoneDone = await completeHandshake(phoneEph, laptopFrame.ephemeralPk, sessionId);
  const laptopDone = await completeHandshake(laptopEph, phoneFrame.ephemeralPk, sessionId);
  if (phoneDone.fingerprint !== laptopDone.fingerprint) {
    throw new Error("session fingerprints do not match");
  }

  return {
    phoneIdentity,
    laptopIdentity,
    phoneSession: new SecureSession("phone", sessionId, phoneDone.keys),
    laptopSession: new SecureSession("laptop", sessionId, laptopDone.keys),
    handshake: {
      sessionId: toHex(sessionId),
      phoneIdentity: toHex(phoneIdentity.publicKey),
      laptopIdentity: toHex(laptopIdentity.publicKey),
      phoneEphemeral: toHex(phoneEph.publicKey),
      laptopEphemeral: toHex(laptopEph.publicKey),
      phoneSignature: toHex(phoneSig),
      laptopSignature: toHex(laptopSig),
      phoneFingerprint: phoneDone.fingerprint,
      laptopFingerprint: laptopDone.fingerprint,
    },
    lastAcceptedPhoneFrame: null,
  };
}

export async function sendCommand(
  session: SessionHandle,
  command: string,
  options: {
    tamper: boolean;
    replay: boolean;
    onSighting: (sighting: RelaySighting) => void;
  },
): Promise<{
  request: FrameView;
  response: FrameView | null;
  laptopPlaintext: string | null;
  phonePlaintext: string | null;
  rejection: string | null;
}> {
  let outbound: Uint8Array;
  let replayed = false;

  if (options.replay) {
    if (!session.lastAcceptedPhoneFrame) {
      throw new Error("Send a command before replaying a frame.");
    }
    outbound = session.lastAcceptedPhoneFrame;
    replayed = true;
  } else {
    outbound = await session.phoneSession.encrypt(command);
  }

  const requestFrame = asData(decodeFrame(outbound));
  const request = describeFrame(requestFrame, replayed ? "(replayed frame)" : command);

  let delivered: Uint8Array = outbound.slice();
  if (options.tamper) {
    delivered = tamperDataFrame(delivered);
  }
  observe(
    delivered,
    "phone",
    "laptop",
    options.tamper,
    replayed,
    options.onSighting,
    [command, "git status", "git diff --stat", "pytest -q"],
  );

  try {
    const laptopPlaintext = await session.laptopSession.decrypt(delivered);
    const output = runSimulatedCommand(laptopPlaintext);
    const responseBytes = await session.laptopSession.encrypt(output);
    const responseFrame = asData(decodeFrame(responseBytes));
    observe(responseBytes, "laptop", "phone", false, false, options.onSighting, [
      "working tree clean",
      "passed",
      "file changed",
    ]);
    const phonePlaintext = await session.phoneSession.decrypt(responseBytes);
    if (!replayed && !options.tamper) {
      session.lastAcceptedPhoneFrame = outbound;
    }
    return {
      request,
      response: describeFrame(responseFrame, output),
      laptopPlaintext,
      phonePlaintext,
      rejection: null,
    };
  } catch (err) {
    const rejection =
      err instanceof AuthError || err instanceof Error
        ? err.message
        : "Laptop rejected the frame.";
    return {
      request,
      response: null,
      laptopPlaintext: null,
      phonePlaintext: null,
      rejection,
    };
  }
}

function observe(
  frame: Uint8Array,
  from: "phone" | "laptop",
  to: "phone" | "laptop",
  tampered: boolean,
  replayed: boolean,
  onSighting: (sighting: RelaySighting) => void,
  needles: string[] = [],
): Uint8Array {
  const decoded = decodeFrame(frame);
  onSighting({
    from,
    to,
    kind: decoded.type === TYPE_DATA ? "data" : "handshake",
    bytes: frame.length,
    hex: toHex(frame),
    tampered,
    replayed,
    sawPlaintext: needles.some((needle) => containsUtf8(frame, needle)),
  });
  return frame;
}

function describeFrame(frame: DataFrame, plaintext: string): FrameView {
  return {
    plaintext,
    nonce: toHex(frame.nonce),
    aad: toHex(buildAad(frame.sessionId, frame.direction, frame.sequence)),
    ciphertext: toHex(frame.ciphertext),
    tag: toHex(frame.tag),
    sequence: frame.sequence.toString(),
    direction: frame.direction === 0 ? "phone to laptop" : "laptop to phone",
    packetHex: toHex(
      encodeData({
        sessionId: frame.sessionId,
        direction: frame.direction,
        sequence: frame.sequence,
        nonce: frame.nonce,
        ciphertext: frame.ciphertext,
        tag: frame.tag,
      }),
    ),
  };
}

function asData(frame: ReturnType<typeof decodeFrame>): DataFrame {
  if (frame.type !== TYPE_DATA) {
    throw new Error("expected data frame");
  }
  return frame;
}
