# Rex E2E encryption POC

Educational proof of concept for end-to-end encryption across a blind relay.

Live demo: [https://cparikh-lab.github.io/rex-e2e-poc/](https://cparikh-lab.github.io/rex-e2e-poc/)

Source: [https://github.com/cparikh-lab/rex-e2e-poc](https://github.com/cparikh-lab/rex-e2e-poc)

Companion to Chintan Parikh's article [How Encryption on Rex Works](https://x.com/cparikh_/status/2137624016152359070) ([@cparikh_](https://x.com/cparikh_)).

The scenario is the one from that article: a phone on cellular talks to a laptop behind a work VPN through a relay on the public internet. The relay forwards packets. It never gets the session keys, so it cannot read `git status` or the terminal output.

This repository is a teaching model of those properties. Production Rex pairing uses WireGuard with a pre-shared key, and relay TLS uses hybrid X25519MLKEM768. The POC uses a smaller, readable protocol so every key, nonce, ciphertext, and auth tag can be inspected.

## Protocol

1. **Device identity.** Phone and laptop each hold an Ed25519 keypair. Those public keys are the paired trust roots.
2. **Session handshake.** Each side generates an ephemeral X25519 keypair and signs the handshake transcript with its Ed25519 identity. Both sides compute the same X25519 shared secret.
3. **Key derivation.** HKDF-SHA256 derives two directional AES-256-GCM keys: phone-to-laptop and laptop-to-phone. The session id is the HKDF salt. Ephemeral secrets are discarded after the session, which gives forward secrecy.
4. **Authenticated frames.** Each payload is sealed with AES-256-GCM: 96-bit nonce, 128-bit auth tag. Additional authenticated data binds session id, direction, and sequence number. A replayed or reordered frame fails verification.
5. **Blind relay.** The relay forwards opaque frames and can log the exact ciphertext hex. It has no shared secret.

The relay can still see timing, packet sizes, public keys, and other connection metadata.

## Requirements

- Node.js 20 or later

## Run the CLI demo

```bash
npm install
npm run demo
```

The demo starts a local TCP relay, pairs a phone and laptop, runs the `git status` walkthrough, then flips one byte in flight and shows the laptop reject the frame.

Optional relay process:

```bash
npm run relay -- --port 9418
npm run relay -- --port 9418 --tamper
```

## Tests

```bash
npm test
```

The tests cover handshake signatures, matching key derivation, AES-256-GCM round trips, AAD and sequence checks, replay rejection, 1-byte tamper rejection, and a full relay walkthrough that asserts the relay never sees command plaintext.

## Web app

The companion app runs the same protocol in the browser with live cryptography. X25519 and Ed25519 come from `@noble/curves`. HKDF-SHA256 and AES-256-GCM come from the Web Crypto API. A Three.js scene above the 2D inspector animates handshake pulses, encrypted packets, tamper rejection, and replay rejection. Drag to orbit, and use Reset view to restore the camera. If WebGL is unavailable, the 2D inspector still works.

```bash
npm install
npm run dev
```

Then open the local URL printed by Vite.

Production build:

```bash
npm run build
```

Static files are written to `web/dist`. The Vite base path defaults to `./`, which works for GitHub Pages project sites. Override it when needed:

```bash
BASE_PATH=/rex-e2e-poc/ npm run build
```

## Layout

```
cli/     Node.js CLI, TCP blind relay, demo, and tests
web/     Vite + React companion app
```

## License

MIT
