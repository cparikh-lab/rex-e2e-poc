import {
  forwardRef,
  useEffect,
  useImperativeHandle,
  useRef,
  useState,
} from "react";
import {
  canUseWebGL,
  PacketFlowScene,
  type SceneAction,
} from "./packetFlow";

export type PacketFlowHandle = {
  play: (action: SceneAction) => Promise<void>;
  resetView: () => void;
};

export const PacketFlow = forwardRef<PacketFlowHandle>(function PacketFlow(_, ref) {
  const hostRef = useRef<HTMLDivElement>(null);
  const sceneRef = useRef<PacketFlowScene | null>(null);
  const [webgl] = useState(() => canUseWebGL());
  const [caption, setCaption] = useState("Idle. Pair the devices to start a session.");

  useImperativeHandle(ref, () => ({
    async play(action) {
      setCaption(captionFor(action));
      if (!sceneRef.current) return;
      await sceneRef.current.play(action);
      setCaption(doneCaptionFor(action));
    },
    resetView() {
      sceneRef.current?.resetView();
    },
  }));

  useEffect(() => {
    if (!webgl || !hostRef.current) return;
    const scene = new PacketFlowScene(hostRef.current);
    sceneRef.current = scene;
    const observer = new ResizeObserver(() => scene.resize());
    observer.observe(hostRef.current);
    return () => {
      observer.disconnect();
      scene.dispose();
      sceneRef.current = null;
    };
  }, [webgl]);

  return (
    <section className="scene-shell" aria-label="3D packet flow">
      <div className="scene-toolbar">
        <div>
          <h2>Packet flow</h2>
          <p className="muted">{caption}</p>
        </div>
        <button type="button" onClick={() => sceneRef.current?.resetView()} disabled={!webgl}>
          Reset view
        </button>
      </div>
      {webgl ? (
        <div className="scene-canvas" ref={hostRef} />
      ) : (
        <div className="scene-fallback">
          <p>WebGL is unavailable in this browser. The 2D inspector below still shows the live cryptographic state.</p>
          <div className="scene-fallback-nodes">
            <span>Phone</span>
            <span>Blind relay</span>
            <span>Laptop</span>
          </div>
        </div>
      )}
      <p className="scene-hint muted">Drag to orbit. Scroll or pinch to zoom.</p>
    </section>
  );
});

function captionFor(action: SceneAction): string {
  switch (action) {
    case "clear":
      return "Idle. Pair the devices to start a session.";
    case "handshake-out":
      return "Phone public keys are crossing the blind relay.";
    case "handshake-back":
      return "Laptop public keys are crossing the blind relay.";
    case "session":
      return "Matching session keys are live on Phone and Laptop. The relay stays untrusted.";
    case "command":
      return "Opaque encrypted command is traveling Phone to Relay to Laptop.";
    case "response":
      return "Encrypted terminal output is returning Laptop to Relay to Phone.";
    case "tamper":
      return "Relay flipped 1 bit. Laptop will reject the frame after AES-GCM verification.";
    case "replay":
      return "Replayed packet is hitting the Laptop and will fail the sequence check.";
  }
}

function doneCaptionFor(action: SceneAction): string {
  switch (action) {
    case "clear":
      return "Idle. Pair the devices to start a session.";
    case "handshake-out":
      return "Phone public keys reached the Laptop through the relay.";
    case "handshake-back":
      return "Laptop public keys reached the Phone through the relay.";
    case "session":
      return "Matching session keys are live on Phone and Laptop. The relay stays untrusted.";
    case "command":
      return "Laptop received the opaque encrypted command.";
    case "response":
      return "Phone received the encrypted terminal output.";
    case "tamper":
      return "Laptop rejected the tampered packet after AES-GCM verification.";
    case "replay":
      return "Laptop rejected the replayed packet on sequence and AAD mismatch.";
  }
}
