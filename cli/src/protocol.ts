import { concatBytes, readU64be, u64be } from "./bytes.js";

export const MAGIC = Buffer.from("REX1");
export const TYPE_HANDSHAKE = 1;
export const TYPE_DATA = 2;
export const ROLE_PHONE = 0;
export const ROLE_LAPTOP = 1;
export const DIR_PHONE_TO_LAPTOP = 0;
export const DIR_LAPTOP_TO_PHONE = 1;

export const HANDSHAKE_FRAME_LENGTH = 4 + 1 + 1 + 16 + 32 + 32 + 64;
export const DATA_HEADER_LENGTH = 4 + 1 + 16 + 1 + 8 + 12 + 4;
export const DATA_TAG_LENGTH = 16;

export type HandshakeFrame = {
  type: typeof TYPE_HANDSHAKE;
  role: number;
  sessionId: Buffer;
  identityPk: Buffer;
  ephemeralPk: Buffer;
  signature: Buffer;
};

export type DataFrame = {
  type: typeof TYPE_DATA;
  sessionId: Buffer;
  direction: number;
  sequence: bigint;
  nonce: Buffer;
  ciphertext: Buffer;
  tag: Buffer;
};

export type Frame = HandshakeFrame | DataFrame;

export function encodeHandshake(frame: Omit<HandshakeFrame, "type">): Buffer {
  assertLen(frame.sessionId, 16, "session id");
  assertLen(frame.identityPk, 32, "identity public key");
  assertLen(frame.ephemeralPk, 32, "ephemeral public key");
  assertLen(frame.signature, 64, "signature");
  if (frame.role !== ROLE_PHONE && frame.role !== ROLE_LAPTOP) {
    throw new Error("invalid handshake role");
  }

  return concatBytes(
    MAGIC,
    Buffer.from([TYPE_HANDSHAKE, frame.role]),
    frame.sessionId,
    frame.identityPk,
    frame.ephemeralPk,
    frame.signature,
  );
}

export function encodeData(frame: Omit<DataFrame, "type">): Buffer {
  assertLen(frame.sessionId, 16, "session id");
  assertLen(frame.nonce, 12, "nonce");
  assertLen(frame.tag, 16, "tag");
  if (frame.direction !== DIR_PHONE_TO_LAPTOP && frame.direction !== DIR_LAPTOP_TO_PHONE) {
    throw new Error("invalid data direction");
  }

  const length = Buffer.alloc(4);
  length.writeUInt32BE(frame.ciphertext.length);

  return concatBytes(
    MAGIC,
    Buffer.from([TYPE_DATA]),
    frame.sessionId,
    Buffer.from([frame.direction]),
    u64be(frame.sequence),
    frame.nonce,
    length,
    frame.ciphertext,
    frame.tag,
  );
}

export function decodeFrame(bytes: Uint8Array): Frame {
  const buf = Buffer.from(bytes);
  if (buf.length < 5) {
    throw new Error("frame too short");
  }
  if (!buf.subarray(0, 4).equals(MAGIC)) {
    throw new Error("bad frame magic");
  }

  const type = buf[4];
  if (type === TYPE_HANDSHAKE) {
    return decodeHandshake(buf);
  }
  if (type === TYPE_DATA) {
    return decodeData(buf);
  }
  throw new Error(`unknown frame type ${type}`);
}

export function isDataFrame(bytes: Uint8Array): boolean {
  const buf = Buffer.from(bytes);
  return buf.length >= 5 && buf.subarray(0, 4).equals(MAGIC) && buf[4] === TYPE_DATA;
}

export function tamperDataFrame(bytes: Uint8Array): Buffer {
  const buf = Buffer.from(bytes);
  if (!isDataFrame(buf)) {
    throw new Error("tamper expects a data frame");
  }
  const decoded = decodeData(buf);
  const copy = Buffer.from(buf);
  if (decoded.ciphertext.length > 0) {
    const offset = DATA_HEADER_LENGTH;
    copy[offset] = copy[offset] ^ 0x01;
  } else {
    const tagOffset = copy.length - DATA_TAG_LENGTH;
    copy[tagOffset] = copy[tagOffset] ^ 0x01;
  }
  return copy;
}

function decodeHandshake(buf: Buffer): HandshakeFrame {
  if (buf.length !== HANDSHAKE_FRAME_LENGTH) {
    throw new Error("invalid handshake frame length");
  }
  const role = buf[5];
  if (role !== ROLE_PHONE && role !== ROLE_LAPTOP) {
    throw new Error("invalid handshake role");
  }
  return {
    type: TYPE_HANDSHAKE,
    role,
    sessionId: buf.subarray(6, 22),
    identityPk: buf.subarray(22, 54),
    ephemeralPk: buf.subarray(54, 86),
    signature: buf.subarray(86, 150),
  };
}

function decodeData(buf: Buffer): DataFrame {
  if (buf.length < DATA_HEADER_LENGTH + DATA_TAG_LENGTH) {
    throw new Error("data frame too short");
  }
  const direction = buf[21];
  if (direction !== DIR_PHONE_TO_LAPTOP && direction !== DIR_LAPTOP_TO_PHONE) {
    throw new Error("invalid data direction");
  }
  const ciphertextLength = buf.readUInt32BE(42);
  const expected = DATA_HEADER_LENGTH + ciphertextLength + DATA_TAG_LENGTH;
  if (buf.length !== expected) {
    throw new Error("data frame length mismatch");
  }
  const ciphertextStart = DATA_HEADER_LENGTH;
  const tagStart = ciphertextStart + ciphertextLength;
  return {
    type: TYPE_DATA,
    sessionId: buf.subarray(5, 21),
    direction,
    sequence: readU64be(buf, 22),
    nonce: buf.subarray(30, 42),
    ciphertext: buf.subarray(ciphertextStart, tagStart),
    tag: buf.subarray(tagStart),
  };
}

function assertLen(bytes: Uint8Array, length: number, label: string): void {
  if (bytes.length !== length) {
    throw new Error(`${label} must be ${length} bytes`);
  }
}
