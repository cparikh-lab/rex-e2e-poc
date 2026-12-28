export function toHex(bytes: Uint8Array, group = 0): string {
  const hex = Buffer.from(bytes).toString("hex");
  if (group <= 0) return hex;
  const parts: string[] = [];
  for (let i = 0; i < hex.length; i += group) {
    parts.push(hex.slice(i, i + group));
  }
  return parts.join(" ");
}

export function fromHex(hex: string): Buffer {
  const clean = hex.replace(/\s+/g, "");
  if (clean.length % 2 !== 0) {
    throw new Error("hex string has odd length");
  }
  return Buffer.from(clean, "hex");
}

export function concatBytes(...parts: Uint8Array[]): Buffer {
  return Buffer.concat(parts.map((part) => Buffer.from(part)));
}

export function utf8(text: string): Buffer {
  return Buffer.from(text, "utf8");
}

export function fingerprint(bytes: Uint8Array, chars = 16): string {
  return toHex(bytes).slice(0, chars);
}

export function u64be(value: number | bigint): Buffer {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(value));
  return buf;
}

export function readU64be(buf: Buffer, offset: number): bigint {
  return buf.readBigUInt64BE(offset);
}

export function containsUtf8(haystack: Uint8Array, needle: string): boolean {
  return Buffer.from(haystack).includes(Buffer.from(needle, "utf8"));
}
