import { useMemo, useRef, useState } from "react";
import {
  pairAndHandshake,
  sendCommand,
  type FrameView,
  type HandshakeView,
  type RelaySighting,
  type SessionHandle,
} from "./engine";
import { PacketFlow, type PacketFlowHandle } from "./scene/PacketFlow";
import { COMMAND_PRESETS } from "./terminal";

const ARTICLE_URL = "https://x.com/cparikh_/status/2137624016152359070";
const AUTHOR_URL = "https://x.com/cparikh_";
const DEMO_URL = "https://cparikh-lab.github.io/rex-e2e-poc/";
const SOURCE_URL = "https://github.com/cparikh-lab/rex-e2e-poc";

type Phase = "idle" | "ready" | "busy";

export function App() {
  const [phase, setPhase] = useState<Phase>("idle");
  const [session, setSession] = useState<SessionHandle | null>(null);
  const [handshake, setHandshake] = useState<HandshakeView | null>(null);
  const [sightings, setSightings] = useState<RelaySighting[]>([]);
  const [command, setCommand] = useState("git status");
  const [tamper, setTamper] = useState(false);
  const [replay, setReplay] = useState(false);
  const [request, setRequest] = useState<FrameView | null>(null);
  const [response, setResponse] = useState<FrameView | null>(null);
  const [laptopPlaintext, setLaptopPlaintext] = useState<string | null>(null);
  const [phoneOutput, setPhoneOutput] = useState<string | null>(null);
  const [rejection, setRejection] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState("Pair the devices to start a session.");
  const sceneRef = useRef<PacketFlowHandle>(null);

  const lastSighting = sightings.at(-1) ?? null;
  const relayFocus =
    [...sightings].reverse().find((sighting) => sighting.from === "phone" && sighting.kind === "data") ??
    lastSighting;
  const canSend = phase === "ready" && session !== null;

  const relaySummary = useMemo(() => {
    if (!relayFocus) return "Waiting for the first packet.";
    if (relayFocus.sawPlaintext) return "Plaintext needle found. This should not happen.";
    return "Ciphertext and routing metadata only. No shared secret.";
  }, [relayFocus]);

  async function onPair() {
    setPhase("busy");
    setError(null);
    setRejection(null);
    setRequest(null);
    setResponse(null);
    setLaptopPlaintext(null);
    setPhoneOutput(null);
    setSightings([]);
    setStatus("Generating Ed25519 identities and ephemeral X25519 keys.");
    await sceneRef.current?.play("clear");
    try {
      const nextSightings: RelaySighting[] = [];
      const next = await pairAndHandshake((sighting) => {
        nextSightings.push(sighting);
      });
      setSession(next);
      setStatus("Phone handshake public keys crossed the blind relay.");
      await sceneRef.current?.play("handshake-out");
      setSightings([nextSightings[0]]);
      setStatus("Laptop handshake public keys crossed the blind relay.");
      await sceneRef.current?.play("handshake-back");
      setSightings(nextSightings);
      await sceneRef.current?.play("session");
      setHandshake(next.handshake);
      setStatus("Session fingerprints match. The relay still has no shared secret.");
      setPhase("ready");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Handshake failed.");
      setPhase("idle");
    }
  }

  async function onSend(nextCommand = command) {
    if (!session) return;
    setPhase("busy");
    setError(null);
    setRejection(null);
    setCommand(nextCommand);
    setStatus(
      replay
        ? "Replaying the last phone frame through the relay."
        : `Encrypting ${nextCommand} on the phone.`,
    );
    try {
      const result = await sendCommand(session, nextCommand, {
        tamper,
        replay,
        onSighting: (sighting) => {
          setSightings((current) => [...current, sighting]);
        },
      });
      if (replay) {
        await sceneRef.current?.play("replay");
      } else if (tamper) {
        await sceneRef.current?.play("tamper");
      } else {
        await sceneRef.current?.play("command");
        if (!result.rejection) {
          await sceneRef.current?.play("response");
        }
      }
      setRequest(result.request);
      setResponse(result.response);
      setLaptopPlaintext(result.laptopPlaintext);
      if (result.phonePlaintext) {
        setPhoneOutput(result.phonePlaintext);
      }
      setRejection(result.rejection);
      if (result.rejection) {
        setStatus(
          replay
            ? "Laptop rejected the replayed frame because the sequence number was already used."
            : "Laptop rejected the frame during AES-256-GCM verification.",
        );
      } else {
        setStatus("Phone decrypted the laptop terminal output.");
      }
      setPhase("ready");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Send failed.");
      setPhase("ready");
    }
  }

  return (
    <div className="page">
      <header className="header">
        <div>
          <p className="kicker">Educational proof of concept</p>
          <h1>End-to-end encryption across a blind relay</h1>
          <p className="lede">
            Phone on cellular, blind relay on the public internet, laptop behind a
            work VPN. The relay forwards packets. Only the paired devices can read
            the terminal session.
          </p>
        </div>
        <nav className="header-links">
          <a href={ARTICLE_URL}>How Encryption on Rex Works</a>
          <a href={AUTHOR_URL}>@cparikh_ on X</a>
          <a href={DEMO_URL}>Live demo</a>
          <a href={SOURCE_URL}>Source on GitHub</a>
        </nav>
      </header>

      <section className="controls" aria-label="Session controls">
        <button className="primary" onClick={() => void onPair()} disabled={phase === "busy"}>
          Pair and handshake
        </button>
        <div className="presets">
          {COMMAND_PRESETS.map((preset) => (
            <button
              key={preset}
              onClick={() => void onSend(preset)}
              disabled={!canSend}
            >
              {preset}
            </button>
          ))}
        </div>
        <form
          className="custom"
          onSubmit={(event) => {
            event.preventDefault();
            void onSend(command);
          }}
        >
          <input
            value={command}
            onChange={(event) => setCommand(event.target.value)}
            aria-label="Custom command"
            disabled={!canSend}
          />
          <button type="submit" disabled={!canSend || command.trim().length === 0}>
            Send encrypted command
          </button>
        </form>
        <label className="toggle">
          <input
            type="checkbox"
            checked={tamper}
            onChange={(event) => {
              setTamper(event.target.checked);
              if (event.target.checked) setReplay(false);
            }}
            disabled={phase === "busy"}
          />
          Flip 1 bit at the relay
        </label>
        <label className="toggle">
          <input
            type="checkbox"
            checked={replay}
            onChange={(event) => {
              setReplay(event.target.checked);
              if (event.target.checked) setTamper(false);
            }}
            disabled={phase === "busy"}
          />
          Replay last sequence number
        </label>
      </section>

      <p className="status" role="status">
        {status}
      </p>
      {error ? <p className="error">{error}</p> : null}

      <PacketFlow ref={sceneRef} />

      <section className="diagram" aria-label="Three node architecture">
        <NodeCard
          title="Phone"
          subtitle="iOS / Cellular"
          role="phone"
          identity={handshake?.phoneIdentity}
          ephemeral={handshake?.phoneEphemeral}
          fingerprint={handshake?.phoneFingerprint}
          body={
            rejection && request?.plaintext === "(replayed frame)"
              ? "Replayed the last accepted frame."
              : phoneOutput
                ? phoneOutput
                : request
                  ? `Sent: ${request.plaintext}`
                  : handshake
                    ? "Handshake verified. Ready to send a command."
                    : "No session yet."
          }
        />
        <RelayCard sighting={relayFocus} summary={relaySummary} count={sightings.length} />
        <NodeCard
          title="Laptop"
          subtitle="Work VPN"
          role="laptop"
          identity={handshake?.laptopIdentity}
          ephemeral={handshake?.laptopEphemeral}
          fingerprint={handshake?.laptopFingerprint}
          body={
            rejection
              ? rejection
              : laptopPlaintext
                ? `Decrypted command: ${laptopPlaintext}`
                : handshake
                  ? "Handshake verified. Waiting for a command."
                  : "No session yet."
          }
          alert={Boolean(rejection)}
        />
      </section>

      <section className="inspector">
        <div className="panel">
          <h2>Handshake inspector</h2>
          {handshake ? (
            <dl className="kv">
              <Row label="Session id" value={handshake.sessionId} />
              <Row label="Phone signature" value={handshake.phoneSignature} />
              <Row label="Laptop signature" value={handshake.laptopSignature} />
              <Row label="Phone fingerprint" value={handshake.phoneFingerprint} />
              <Row label="Laptop fingerprint" value={handshake.laptopFingerprint} />
            </dl>
          ) : (
            <p className="muted">Run Pair and handshake to compute live keys.</p>
          )}
        </div>

        <div className="panel">
          <h2>Phone to laptop frame</h2>
          {request ? <FrameDetails frame={request} /> : <p className="muted">No command sent yet.</p>}
        </div>

        <div className="panel">
          <h2>What the blind relay sees</h2>
          {relayFocus ? (
            <>
              <p className="muted">
                {relayFocus.from} to {relayFocus.to}, {relayFocus.bytes} bytes
                {relayFocus.tampered ? ", tampered in flight" : ""}
                {relayFocus.replayed ? ", replayed frame" : ""}
              </p>
              <pre className="hex">{wrapHex(relayFocus.hex)}</pre>
              <p className={relayFocus.sawPlaintext ? "error" : "ok"}>
                {relayFocus.sawPlaintext
                  ? "Plaintext was visible in the relay bytes."
                  : "Plaintext scan found no command or terminal text."}
              </p>
              {lastSighting && lastSighting !== relayFocus ? (
                <p className="muted">
                  Latest forwarded packet: {lastSighting.from} to {lastSighting.to},{" "}
                  {lastSighting.bytes} bytes.
                </p>
              ) : null}
            </>
          ) : (
            <p className="muted">The relay log is empty.</p>
          )}
        </div>

        <div className="panel">
          <h2>Laptop to phone frame</h2>
          {rejection ? (
            <div className="reject">
              <p>Packet rejected.</p>
              <p>{rejection}</p>
              <p>
                AES-256-GCM verifies the auth tag over the ciphertext and the AAD
                that binds session id, direction, and sequence number. A flipped
                bit or a replayed sequence fails that check, so the laptop never
                runs the command.
              </p>
            </div>
          ) : response ? (
            <FrameDetails frame={response} />
          ) : (
            <p className="muted">No response yet.</p>
          )}
        </div>
      </section>

      {phoneOutput ? (
        <section className="panel terminal">
          <h2>Phone terminal</h2>
          <pre>{phoneOutput}</pre>
        </section>
      ) : null}

      <section className="notes">
        <h2>Architecture and protocol notes</h2>
        <div className="note-grid">
          <article>
            <h3>What this POC shows</h3>
            <p>
              Devices hold long-term Ed25519 identity keys. Each session runs an
              ephemeral X25519 exchange. Those ephemeral public keys are signed by
              the identity keys, so a relay cannot swap in its own keys without
              detection. HKDF-SHA256 then derives separate phone-to-laptop and
              laptop-to-phone AES-256-GCM keys.
            </p>
          </article>
          <article>
            <h3>Forward secrecy</h3>
            <p>
              Session keys come from ephemeral X25519 secrets that are discarded
              after the session. Later compromise of a long-term identity key does
              not recover past session traffic.
            </p>
          </article>
          <article>
            <h3>What the relay can still see</h3>
            <p>
              A blind relay can still observe connection metadata: timing, packet
              sizes, public keys, session identifiers, and sequence numbers. It
              cannot read commands or terminal output, and it cannot forge a valid
              auth tag.
            </p>
          </article>
          <article>
            <h3>Post-quantum note</h3>
            <p>
              This POC uses classical X25519. The upgrade path is a hybrid
              ML-KEM plus X25519 exchange, so an attacker would need to break both.
              Production Rex pairing uses WireGuard with a pre-shared key, and
              relay TLS uses hybrid X25519MLKEM768. This page is an educational
              model of the end-to-end properties, not a reimplementation of that
              stack.
            </p>
          </article>
        </div>
      </section>

      <footer className="footer">
        <p>
          Companion to{" "}
          <a href={ARTICLE_URL}>How Encryption on Rex Works</a> by{" "}
          <a href={AUTHOR_URL}>@cparikh_</a>. Live demo:{" "}
          <a href={DEMO_URL}>cparikh-lab.github.io/rex-e2e-poc</a>. Source:{" "}
          <a href={SOURCE_URL}>github.com/cparikh-lab/rex-e2e-poc</a>.
        </p>
      </footer>
    </div>
  );
}

function NodeCard(props: {
  title: string;
  subtitle: string;
  role: "phone" | "laptop";
  identity?: string;
  ephemeral?: string;
  fingerprint?: string;
  body: string;
  alert?: boolean;
}) {
  return (
    <article className={`node ${props.role}${props.alert ? " alert" : ""}`}>
      <header>
        <h2>{props.title}</h2>
        <p>{props.subtitle}</p>
      </header>
      <dl className="kv compact">
        <Row label="Ed25519 identity" value={shortHex(props.identity)} />
        <Row label="X25519 ephemeral" value={shortHex(props.ephemeral)} />
        <Row label="Session fingerprint" value={props.fingerprint ?? "none"} />
      </dl>
      <pre className="node-body">{props.body}</pre>
    </article>
  );
}

function RelayCard(props: {
  sighting: RelaySighting | null;
  summary: string;
  count: number;
}) {
  return (
    <article className="node relay">
      <header>
        <h2>Blind relay</h2>
        <p>Public internet</p>
      </header>
      <p className="relay-secret">No shared secret</p>
      <p className="muted">{props.summary}</p>
      <p className="muted">{props.count} packets forwarded</p>
      <pre className="hex compact-hex">
        {props.sighting ? wrapHex(props.sighting.hex, 48) : "No packet yet."}
      </pre>
    </article>
  );
}

function FrameDetails({ frame }: { frame: FrameView }) {
  return (
    <dl className="kv">
      <Row label="Plaintext" value={frame.plaintext} mono={false} pre />
      <Row label="Direction" value={frame.direction} mono={false} />
      <Row label="Sequence" value={frame.sequence} />
      <Row label="Nonce" value={frame.nonce} />
      <Row label="AAD" value={frame.aad} />
      <Row label="Ciphertext" value={frame.ciphertext} />
      <Row label="Auth tag" value={frame.tag} />
    </dl>
  );
}

function Row(props: { label: string; value: string; mono?: boolean; pre?: boolean }) {
  return (
    <>
      <dt>{props.label}</dt>
      <dd className={[props.mono === false ? "" : "mono", props.pre ? "pre" : ""].filter(Boolean).join(" ") || undefined}>
        {props.value}
      </dd>
    </>
  );
}

function shortHex(value?: string): string {
  if (!value) return "none";
  return `${value.slice(0, 16)}...${value.slice(-8)}`;
}

function wrapHex(hex: string, width = 64): string {
  const parts: string[] = [];
  for (let i = 0; i < hex.length; i += width) {
    parts.push(hex.slice(i, i + width));
  }
  return parts.join("\n");
}

