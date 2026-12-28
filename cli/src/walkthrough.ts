import { toHex } from "./bytes.js";
import {
  completeHandshake,
  generateEphemeral,
  generateSessionId,
  signLaptopHandshake,
  signPhoneHandshake,
  verifyLaptopHandshake,
  verifyPhoneHandshake,
} from "./crypto/handshake.js";
import { generateIdentity, type Identity } from "./crypto/identity.js";
import { RelayPeer } from "./peer.js";
import {
  ROLE_LAPTOP,
  ROLE_PHONE,
  TYPE_DATA,
  TYPE_HANDSHAKE,
  decodeFrame,
  encodeHandshake,
} from "./protocol.js";
import type { RunningRelay } from "./relay.js";
import { AuthError, SecureSession } from "./session.js";
import { runSimulatedCommand } from "./terminal.js";

export type WalkthroughResult = {
  phoneFingerprint: string;
  laptopFingerprint: string;
  command: string;
  response: string;
  relaySawPlaintext: boolean;
  tamperRejected: boolean;
  tamperReason: string;
};

export async function runWalkthrough(
  relay: RunningRelay,
  options: { command?: string; log?: boolean } = {},
): Promise<WalkthroughResult> {
  const log = options.log ?? true;
  const command = options.command ?? "git status";
  const phoneIdentity = generateIdentity();
  const laptopIdentity = generateIdentity();

  print(log, "1. Device identity (Ed25519 pairing keys)");
  print(log, `   Phone  identity  ${toHex(phoneIdentity.publicKey)}`);
  print(log, `   Laptop identity  ${toHex(laptopIdentity.publicKey)}`);
  print(log, "   These long-term keys are the paired device trust roots.");
  print(log, "");
  print(log, "2. Blind relay");
  print(log, `   Listening on ${relay.host}:${relay.port}`);
  print(log, "   The relay forwards opaque frames. It has no session keys.");
  print(log, "");

  const [phone, laptop] = await Promise.all([
    RelayPeer.connect(relay.host, relay.port, "phone"),
    RelayPeer.connect(relay.host, relay.port, "laptop"),
  ]);

  try {
    const handshake = await runHandshake(
      phone,
      laptop,
      phoneIdentity,
      laptopIdentity,
      log,
    );

    print(log, "4. Encrypted command");
    print(log, `   Phone plaintext: ${command}`);
    const request = handshake.phoneSession.encrypt(command);
    const requestFrame = decodeFrame(request);
    if (requestFrame.type !== TYPE_DATA) {
      throw new Error("expected data frame");
    }
    print(log, `   nonce       ${toHex(requestFrame.nonce)}`);
    print(log, `   sequence    ${requestFrame.sequence.toString()}`);
    print(log, `   ciphertext  ${toHex(requestFrame.ciphertext)}`);
    print(log, `   auth tag    ${toHex(requestFrame.tag)}`);
    phone.send(request);

    const laptopIncoming = await laptop.receive();
    print(log, `   Relay forwarded ${laptopIncoming.length} opaque bytes to the laptop.`);
    const decryptedCommand = handshake.laptopSession.decrypt(laptopIncoming);
    print(log, `   Laptop verified the tag and decrypted: ${decryptedCommand}`);

    const output = runSimulatedCommand(decryptedCommand);
    print(log, "   Laptop terminal output:");
    for (const line of output.trimEnd().split("\n")) {
      print(log, `     ${line}`);
    }

    const response = handshake.laptopSession.encrypt(output);
    laptop.send(response);
    const phoneIncoming = await phone.receive();
    const decryptedOutput = handshake.phoneSession.decrypt(phoneIncoming);
    print(log, "   Phone verified the tag and decrypted the terminal output.");
    print(log, "");

    print(log, "5. Tamper rejection");
    relay.setTamper(true);
    const tamperCommand = "git diff --stat";
    print(log, `   Phone sends ${tamperCommand} with relay tamper enabled.`);
    phone.send(handshake.phoneSession.encrypt(tamperCommand));
    const tampered = await laptop.receive();
    let tamperRejected = false;
    let tamperReason = "";
    try {
      handshake.laptopSession.decrypt(tampered);
      tamperReason = "tampered frame was accepted";
    } catch (err) {
      tamperRejected = err instanceof AuthError;
      tamperReason = err instanceof Error ? err.message : String(err);
    }
    relay.setTamper(false);
    print(log, `   Laptop result: ${tamperRejected ? "REJECTED" : "ACCEPTED"}`);
    print(log, `   ${tamperReason}`);
    print(log, "");

    const needles = [command, "nothing to commit", "working tree clean"];
    const relaySawPlaintext = relay.logs.some((entry) =>
      needles.some((needle) => Buffer.from(entry.hex, "hex").includes(Buffer.from(needle, "utf8"))),
    );

    return {
      phoneFingerprint: handshake.phoneFingerprint,
      laptopFingerprint: handshake.laptopFingerprint,
      command: decryptedCommand,
      response: decryptedOutput,
      relaySawPlaintext,
      tamperRejected,
      tamperReason,
    };
  } finally {
    phone.close();
    laptop.close();
  }
}

async function runHandshake(
  phone: RelayPeer,
  laptop: RelayPeer,
  phoneIdentity: Identity,
  laptopIdentity: Identity,
  log: boolean,
) {
  print(log, "3. Session handshake");
  const sessionId = generateSessionId();
  const phoneEph = generateEphemeral();
  const laptopEph = generateEphemeral();

  print(log, `   session id              ${toHex(sessionId)}`);
  print(log, `   Phone  X25519 ephemeral ${toHex(phoneEph.publicKey)}`);
  print(log, `   Laptop X25519 ephemeral ${toHex(laptopEph.publicKey)}`);

  const phoneHs = encodeHandshake({
    role: ROLE_PHONE,
    sessionId,
    identityPk: phoneIdentity.publicKey,
    ephemeralPk: phoneEph.publicKey,
    signature: signPhoneHandshake(phoneIdentity, sessionId, phoneEph.publicKey),
  });
  phone.send(phoneHs);

  const phoneHsAtLaptop = decodeFrame(await laptop.receive());
  if (phoneHsAtLaptop.type !== TYPE_HANDSHAKE || phoneHsAtLaptop.role !== ROLE_PHONE) {
    throw new Error("laptop expected phone handshake");
  }
  if (!phoneHsAtLaptop.identityPk.equals(phoneIdentity.publicKey)) {
    throw new Error("phone identity does not match the paired key");
  }
  if (
    !verifyPhoneHandshake(
      phoneIdentity.publicKey,
      phoneHsAtLaptop.sessionId,
      phoneHsAtLaptop.ephemeralPk,
      phoneHsAtLaptop.signature,
    )
  ) {
    throw new Error("phone handshake signature is invalid");
  }
  print(log, "   Laptop verified the phone Ed25519 signature.");

  const laptopHs = encodeHandshake({
    role: ROLE_LAPTOP,
    sessionId,
    identityPk: laptopIdentity.publicKey,
    ephemeralPk: laptopEph.publicKey,
    signature: signLaptopHandshake(
      laptopIdentity,
      sessionId,
      phoneEph.publicKey,
      laptopEph.publicKey,
    ),
  });
  laptop.send(laptopHs);

  const laptopHsAtPhone = decodeFrame(await phone.receive());
  if (laptopHsAtPhone.type !== TYPE_HANDSHAKE || laptopHsAtPhone.role !== ROLE_LAPTOP) {
    throw new Error("phone expected laptop handshake");
  }
  if (!laptopHsAtPhone.identityPk.equals(laptopIdentity.publicKey)) {
    throw new Error("laptop identity does not match the paired key");
  }
  if (
    !verifyLaptopHandshake(
      laptopIdentity.publicKey,
      sessionId,
      phoneEph.publicKey,
      laptopHsAtPhone.ephemeralPk,
      laptopHsAtPhone.signature,
    )
  ) {
    throw new Error("laptop handshake signature is invalid");
  }
  print(log, "   Phone verified the laptop Ed25519 signature.");

  const phoneDone = completeHandshake(phoneEph, laptopHsAtPhone.ephemeralPk, sessionId);
  const laptopDone = completeHandshake(laptopEph, phoneHsAtLaptop.ephemeralPk, sessionId);

  print(log, `   Phone  session fingerprint  ${phoneDone.fingerprint}`);
  print(log, `   Laptop session fingerprint  ${laptopDone.fingerprint}`);
  print(log, "   Relay shared secret: none");
  if (phoneDone.fingerprint !== laptopDone.fingerprint) {
    throw new Error("session fingerprints do not match");
  }
  print(log, "   Fingerprints match. Directional AES-256-GCM keys are ready.");
  print(log, "   Ephemeral X25519 secrets stay on the devices. This is forward secrecy.");
  print(log, "");

  return {
    phoneSession: new SecureSession("phone", sessionId, phoneDone.keys),
    laptopSession: new SecureSession("laptop", sessionId, laptopDone.keys),
    phoneFingerprint: phoneDone.fingerprint,
    laptopFingerprint: laptopDone.fingerprint,
  };
}

function print(enabled: boolean, line: string): void {
  if (enabled) {
    console.log(line);
  }
}
