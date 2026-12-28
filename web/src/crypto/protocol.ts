import { concatBytes, equalBytes, readU64be, u64be } from "./bytes";

export const MAGIC = utf8Magic();
export const TYPE_HANDSHAKE = 1;
export const TYPE_DATA = 2;
export const ROLE_PHONE = 0;
export const ROLE_LAPTOP = 1;
export const DIR_PHONE_TO_LAPTOP = 0;
export const DIR_LAPTOP_TO_PHONE = 1;
export const HANDSHAKE_FRAME_LENGTH = 150;
export const DATA_HEADER_LENGTH = 46;
export const DATA_TAG_LENGTH = 16;

export type HandshakeFrame = {
  type: typeof TYPE_HANDSHAKE;
  role: number;
  sessionId: Uint8Array;
  identityPk: Uint8Array;
  ephemeralPk: Uint8Array;
  signature: Uint8Array;
};

export type DataFrame = {
  type: typeof TYPE_DATA;
  sessionId: Uint8Array;
  direction: number;
  sequence: bigint;
  nonce: Uint8Array;
  ciphertext: Uint8Array;
  tag: Uint8Array;
};

export type Frame = HandshakeFrame | DataFrame;

export function encodeHandshake(frame: Omit<HandshakeFrame, "type">): Uint8Array {
  return concatBytes(
    MAGIC,
    Uint8Array.of(TYPE_HANDSHAKE, frame.role),
    frame.sessionId,
    frame.identityPk,
    frame.ephemeralPk,
    frame.signature,
  );
}

export function encodeData(frame: Omit<DataFrame, "type">): Uint8Array {
  const length = new Uint8Array(4);
  new DataView(length.buffer).setUint32(0, frame.ciphertext.length);
  return concatBytes(
    MAGIC,
    Uint8Array.of(TYPE_DATA),
    frame.sessionId,
    Uint8Array.of(frame.direction),
    u64be(frame.sequence),
    frame.nonce,
    length,
    frame.ciphertext,
    frame.tag,
  );
}

export function decodeFrame(bytes: Uint8Array): Frame {
  if (bytes.length < 5 || !equalBytes(bytes.subarray(0, 4), MAGIC)) {
    throw new Error("bad frame magic");
  }
  if (bytes[4] === TYPE_HANDSHAKE) return decodeHandshake(bytes);
  if (bytes[4] === TYPE_DATA) return decodeData(bytes);
  throw new Error(`unknown frame type ${bytes[4]}`);
}

export function isDataFrame(bytes: Uint8Array): boolean {
  return bytes.length >= 5 && equalBytes(bytes.subarray(0, 4), MAGIC) && bytes[4] === TYPE_DATA;
}

export function tamperDataFrame(bytes: Uint8Array): Uint8Array {
  if (!isDataFrame(bytes)) {
    throw new Error("tamper expects a data frame");
  }
  const copy = bytes.slice();
  const decoded = decodeData(copy);
  if (decoded.ciphertext.length > 0) {
    copy[DATA_HEADER_LENGTH] = copy[DATA_HEADER_LENGTH] ^ 0x01;
  } else {
    copy[copy.length - DATA_TAG_LENGTH] ^= 0x01;
  }
  return copy;
}

function decodeHandshake(bytes: Uint8Array): HandshakeFrame {
  if (bytes.length !== HANDSHAKE_FRAME_LENGTH) {
    throw new Error("invalid handshake frame length");
  }
  return {
    type: TYPE_HANDSHAKE,
    role: bytes[5],
    sessionId: bytes.subarray(6, 22),
    identityPk: bytes.subarray(22, 54),
    ephemeralPk: bytes.subarray(54, 86),
    signature: bytes.subarray(86, 150),
  };
}

function decodeData(bytes: Uint8Array): DataFrame {
  if (bytes.length < DATA_HEADER_LENGTH + DATA_TAG_LENGTH) {
    throw new Error("data frame too short");
  }
  const ciphertextLength = new DataView(
    bytes.buffer,
    bytes.byteOffset,
    bytes.byteLength,
  ).getUint32(42);
  const expected = DATA_HEADER_LENGTH + ciphertextLength + DATA_TAG_LENGTH;
  if (bytes.length !== expected) {
    throw new Error("data frame length mismatch");
  }
  const ciphertextStart = DATA_HEADER_LENGTH;
  const tagStart = ciphertextStart + ciphertextLength;
  return {
    type: TYPE_DATA,
    sessionId: bytes.subarray(5, 21),
    direction: bytes[21],
    sequence: readU64be(bytes, 22),
    nonce: bytes.subarray(30, 42),
    ciphertext: bytes.subarray(ciphertextStart, tagStart),
    tag: bytes.subarray(tagStart),
  };
}

function utf8Magic(): Uint8Array {
  return Uint8Array.of(0x52, 0x45, 0x58, 0x31);
}
