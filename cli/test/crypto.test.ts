import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { buildAad, open, seal } from "../src/crypto/aead.js";
import {
  completeHandshake,
  generateEphemeral,
  generateSessionId,
  signLaptopHandshake,
  signPhoneHandshake,
  verifyLaptopHandshake,
  verifyPhoneHandshake,
} from "../src/crypto/handshake.js";
import { generateIdentity, signMessage, verifySignature } from "../src/crypto/identity.js";
import { deriveSessionKeys, sessionFingerprint } from "../src/crypto/kdf.js";
import {
  DIR_PHONE_TO_LAPTOP,
  encodeData,
  tamperDataFrame,
} from "../src/protocol.js";
import { AuthError, SecureSession } from "../src/session.js";

describe("device identity", () => {
  it("signs and verifies Ed25519 messages", () => {
    const identity = generateIdentity();
    const message = Buffer.from("pair this device");
    const signature = signMessage(identity, message);
    assert.equal(verifySignature(identity.publicKey, message, signature), true);
    assert.equal(
      verifySignature(identity.publicKey, Buffer.from("other"), signature),
      false,
    );
  });
});

describe("handshake and key derivation", () => {
  it("derives matching directional session keys on both devices", () => {
    const phoneId = generateIdentity();
    const laptopId = generateIdentity();
    const sessionId = generateSessionId();
    const phoneEph = generateEphemeral();
    const laptopEph = generateEphemeral();

    const phoneSig = signPhoneHandshake(phoneId, sessionId, phoneEph.publicKey);
    const laptopSig = signLaptopHandshake(
      laptopId,
      sessionId,
      phoneEph.publicKey,
      laptopEph.publicKey,
    );

    assert.equal(
      verifyPhoneHandshake(phoneId.publicKey, sessionId, phoneEph.publicKey, phoneSig),
      true,
    );
    assert.equal(
      verifyLaptopHandshake(
        laptopId.publicKey,
        sessionId,
        phoneEph.publicKey,
        laptopEph.publicKey,
        laptopSig,
      ),
      true,
    );

    const phone = completeHandshake(phoneEph, laptopEph.publicKey, sessionId);
    const laptop = completeHandshake(laptopEph, phoneEph.publicKey, sessionId);

    assert.deepEqual(phone.sharedSecret, laptop.sharedSecret);
    assert.deepEqual(phone.keys.phoneToLaptop, laptop.keys.phoneToLaptop);
    assert.deepEqual(phone.keys.laptopToPhone, laptop.keys.laptopToPhone);
    assert.notDeepEqual(phone.keys.phoneToLaptop, phone.keys.laptopToPhone);
    assert.equal(phone.fingerprint, laptop.fingerprint);
    assert.equal(phone.fingerprint, sessionFingerprint(phone.keys));
  });

  it("rejects a handshake signature from the wrong identity", () => {
    const phoneId = generateIdentity();
    const attacker = generateIdentity();
    const sessionId = generateSessionId();
    const phoneEph = generateEphemeral();
    const signature = signPhoneHandshake(attacker, sessionId, phoneEph.publicKey);
    assert.equal(
      verifyPhoneHandshake(phoneId.publicKey, sessionId, phoneEph.publicKey, signature),
      false,
    );
  });

  it("changes session keys when the session id changes", () => {
    const phoneEph = generateEphemeral();
    const laptopEph = generateEphemeral();
    const first = completeHandshake(phoneEph, laptopEph.publicKey, generateSessionId());
    const second = completeHandshake(phoneEph, laptopEph.publicKey, generateSessionId());
    assert.notEqual(first.fingerprint, second.fingerprint);
  });
});

describe("AES-256-GCM frames", () => {
  it("encrypts and decrypts a command with matching AAD", () => {
    const keys = deriveSessionKeys(Buffer.alloc(32, 7), Buffer.alloc(16, 9));
    const sessionId = Buffer.alloc(16, 9);
    const aad = buildAad(sessionId, DIR_PHONE_TO_LAPTOP, 1);
    const sealed = seal(keys.phoneToLaptop, Buffer.from("git status"), aad);
    const opened = open(keys.phoneToLaptop, sealed, aad);
    assert.equal(opened.toString("utf8"), "git status");
    assert.equal(sealed.nonce.length, 12);
    assert.equal(sealed.tag.length, 16);
  });

  it("rejects a 1-byte ciphertext tamper", () => {
    const keys = deriveSessionKeys(Buffer.alloc(32, 3), Buffer.alloc(16, 4));
    const sessionId = Buffer.alloc(16, 4);
    const aad = buildAad(sessionId, DIR_PHONE_TO_LAPTOP, 1);
    const sealed = seal(keys.phoneToLaptop, Buffer.from("git status"), aad);
    sealed.ciphertext[0] = sealed.ciphertext[0] ^ 0x01;
    assert.throws(() => open(keys.phoneToLaptop, sealed, aad));
  });

  it("rejects an AAD mismatch", () => {
    const keys = deriveSessionKeys(Buffer.alloc(32, 1), Buffer.alloc(16, 2));
    const sessionId = Buffer.alloc(16, 2);
    const sealed = seal(
      keys.phoneToLaptop,
      Buffer.from("git status"),
      buildAad(sessionId, DIR_PHONE_TO_LAPTOP, 1),
    );
    assert.throws(() =>
      open(
        keys.phoneToLaptop,
        sealed,
        buildAad(sessionId, DIR_PHONE_TO_LAPTOP, 2),
      ),
    );
  });
});

describe("session replay and tamper checks", () => {
  it("round-trips phone to laptop and laptop to phone", () => {
    const keys = deriveSessionKeys(Buffer.alloc(32, 5), Buffer.alloc(16, 6));
    const sessionId = Buffer.alloc(16, 6);
    const phone = new SecureSession("phone", sessionId, keys);
    const laptop = new SecureSession("laptop", sessionId, keys);

    const request = phone.encrypt("git status");
    assert.equal(laptop.decrypt(request), "git status");

    const response = laptop.encrypt("working tree clean");
    assert.equal(phone.decrypt(response), "working tree clean");
  });

  it("rejects a replayed sequence number", () => {
    const keys = deriveSessionKeys(Buffer.alloc(32, 8), Buffer.alloc(16, 1));
    const sessionId = Buffer.alloc(16, 1);
    const phone = new SecureSession("phone", sessionId, keys);
    const laptop = new SecureSession("laptop", sessionId, keys);
    const frame = phone.encrypt("git status");
    assert.equal(laptop.decrypt(frame), "git status");
    assert.throws(() => laptop.decrypt(frame), AuthError);
  });

  it("rejects a frame whose ciphertext was flipped in flight", () => {
    const keys = deriveSessionKeys(Buffer.alloc(32, 2), Buffer.alloc(16, 3));
    const sessionId = Buffer.alloc(16, 3);
    const phone = new SecureSession("phone", sessionId, keys);
    const laptop = new SecureSession("laptop", sessionId, keys);
    const frame = phone.encrypt("git status");
    const tampered = tamperDataFrame(frame);
    assert.throws(() => laptop.decrypt(tampered), AuthError);
  });

  it("rejects a frame with a rewritten sequence number", () => {
    const keys = deriveSessionKeys(Buffer.alloc(32, 4), Buffer.alloc(16, 5));
    const sessionId = Buffer.alloc(16, 5);
    const phone = new SecureSession("phone", sessionId, keys);
    const laptop = new SecureSession("laptop", sessionId, keys);
    phone.encrypt("first");
    const second = phone.encrypt("second");
    const decoded = {
      sessionId,
      direction: DIR_PHONE_TO_LAPTOP,
      sequence: 9n,
      nonce: second.subarray(30, 42),
      ciphertext: second.subarray(46, second.length - 16),
      tag: second.subarray(second.length - 16),
    };
    const rewritten = encodeData(decoded);
    assert.throws(() => laptop.decrypt(rewritten), AuthError);
  });
});
