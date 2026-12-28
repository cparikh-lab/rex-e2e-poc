import * as THREE from "three";
import { OrbitControls } from "three/addons/controls/OrbitControls.js";

export type SceneAction =
  | "clear"
  | "handshake-out"
  | "handshake-back"
  | "session"
  | "command"
  | "response"
  | "tamper"
  | "replay";

type NodeId = "phone" | "relay" | "laptop";

const COLORS = {
  ink: 0x161616,
  paper: 0xf7f6f2,
  phone: 0x0b57d0,
  laptop: 0x0f6b4c,
  relay: 0x6f6b63,
  line: 0xb7b1a4,
  danger: 0x9b1c1c,
  packet: 0x1d1d1d,
  pulse: 0x3d4a5c,
};

const POS: Record<NodeId, THREE.Vector3> = {
  phone: new THREE.Vector3(-4.3, 0.15, 0),
  relay: new THREE.Vector3(0, 0.35, 0),
  laptop: new THREE.Vector3(4.3, 0.1, 0),
};

const DEFAULT_CAMERA = new THREE.Vector3(0.2, 4.4, 9.6);
const DEFAULT_TARGET = new THREE.Vector3(0, 0.35, 0);

export class PacketFlowScene {
  private readonly renderer: THREE.WebGLRenderer;
  private readonly scene = new THREE.Scene();
  private readonly camera: THREE.PerspectiveCamera;
  private readonly controls: OrbitControls;
  private readonly startedAt = performance.now();
  private readonly phoneRing: THREE.Mesh;
  private readonly laptopRing: THREE.Mesh;
  private readonly rejectRing: THREE.Mesh;
  private packet: THREE.Object3D | null = null;
  private frame = 0;
  private disposed = false;
  private playing = false;
  private sessionLive = false;
  private hasSized = false;

  constructor(private readonly container: HTMLElement) {
    this.scene.background = new THREE.Color(COLORS.paper);
    this.camera = new THREE.PerspectiveCamera(38, 1, 0.1, 80);
    this.camera.position.copy(DEFAULT_CAMERA);

    this.renderer = new THREE.WebGLRenderer({ antialias: true, alpha: false });
    this.renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    this.renderer.outputColorSpace = THREE.SRGBColorSpace;
    this.container.appendChild(this.renderer.domElement);

    this.controls = new OrbitControls(this.camera, this.renderer.domElement);
    this.controls.enableDamping = true;
    this.controls.dampingFactor = 0.08;
    this.controls.minDistance = 6;
    this.controls.maxDistance = 16;
    this.controls.maxPolarAngle = Math.PI * 0.48;
    this.controls.target.copy(DEFAULT_TARGET);

    this.scene.add(new THREE.AmbientLight(0xffffff, 0.86));
    const key = new THREE.DirectionalLight(0xffffff, 0.55);
    key.position.set(4, 8, 6);
    this.scene.add(key);

    this.addGrid();
    this.addLinks();
    this.addNode("phone");
    this.addNode("relay");
    this.addNode("laptop");

    this.phoneRing = this.makeRing(COLORS.phone);
    this.laptopRing = this.makeRing(COLORS.laptop);
    this.phoneRing.position.set(POS.phone.x, -0.95, POS.phone.z);
    this.laptopRing.position.set(POS.laptop.x, -0.95, POS.laptop.z);
    this.scene.add(this.phoneRing, this.laptopRing);

    this.rejectRing = this.makeRing(COLORS.danger);
    this.rejectRing.position.set(POS.laptop.x, -0.95, POS.laptop.z);
    this.rejectRing.visible = false;
    this.scene.add(this.rejectRing);

    this.resize();
    this.tick();
  }

  resetView(): void {
    this.camera.position.copy(this.fittedCameraPosition());
    this.controls.target.copy(DEFAULT_TARGET);
    this.controls.update();
  }

  resize(): void {
    const width = Math.max(this.container.clientWidth, 1);
    const height = Math.max(this.container.clientHeight, 1);
    this.camera.aspect = width / height;
    this.camera.updateProjectionMatrix();
    this.renderer.setSize(width, height, false);
    if (!this.hasSized) {
      this.hasSized = true;
      this.resetView();
      return;
    }
    this.fitCameraDistance();
  }

  async play(action: SceneAction): Promise<void> {
    if (this.disposed) return;
    if (action === "clear") {
      this.clearSession();
      return;
    }
    this.playing = true;
    try {
      if (action === "handshake-out") {
        await this.travel("phone", "laptop", this.makePulse());
      } else if (action === "handshake-back") {
        await this.travel("laptop", "phone", this.makePulse());
      } else if (action === "session") {
        this.sessionLive = true;
        await this.animate(520, (t) => {
          this.setRing(this.phoneRing, 0.22 + t * 0.78);
          this.setRing(this.laptopRing, 0.22 + t * 0.78);
        });
      } else if (action === "command") {
        await this.travel("phone", "laptop", this.makePacket("data"));
        this.clearPacket();
      } else if (action === "response") {
        await this.travel("laptop", "phone", this.makePacket("data"));
        this.clearPacket();
      } else if (action === "tamper") {
        await this.travel("phone", "laptop", this.makePacket("data"), true);
        await this.rejectAtLaptop();
        this.clearPacket();
      } else if (action === "replay") {
        await this.travel("phone", "laptop", this.makePacket("replay"));
        await this.rejectAtLaptop();
        this.clearPacket();
      }
    } finally {
      this.playing = false;
    }
  }

  dispose(): void {
    this.disposed = true;
    cancelAnimationFrame(this.frame);
    this.controls.dispose();
    this.clearPacket();
    this.scene.traverse((object) => {
      const mesh = object as THREE.Mesh;
      mesh.geometry?.dispose();
      const material = mesh.material;
      if (Array.isArray(material)) {
        material.forEach((entry) => entry.dispose());
      } else {
        material?.dispose();
      }
    });
    this.renderer.dispose();
    this.renderer.domElement.remove();
  }

  private tick = (): void => {
    if (this.disposed) return;
    this.frame = requestAnimationFrame(this.tick);
    this.controls.update();
    if (this.sessionLive && !this.playing) {
      const elapsed = (performance.now() - this.startedAt) / 1000;
      const pulse = 0.78 + Math.sin(elapsed * 1.6) * 0.08;
      this.setRing(this.phoneRing, pulse);
      this.setRing(this.laptopRing, pulse);
    }
    this.renderer.render(this.scene, this.camera);
  };

  private fittedCameraPosition(): THREE.Vector3 {
    const aspect = Math.max(this.camera.aspect, 0.4);
    const vFov = THREE.MathUtils.degToRad(this.camera.fov);
    const hFov = 2 * Math.atan(Math.tan(vFov / 2) * aspect);
    const halfWidth = 6.4;
    const distance = Math.max(9.6, halfWidth / Math.tan(hFov / 2));
    const direction = DEFAULT_CAMERA.clone().sub(DEFAULT_TARGET).normalize();
    return DEFAULT_TARGET.clone().add(direction.multiplyScalar(distance));
  }

  private fitCameraDistance(): void {
    const offset = this.camera.position.clone().sub(this.controls.target);
    const spherical = new THREE.Spherical().setFromVector3(offset);
    const fitted = this.fittedCameraPosition().distanceTo(DEFAULT_TARGET);
    if (spherical.radius < fitted) {
      spherical.radius = fitted;
    } else {
      return;
    }
    this.camera.position.copy(
      this.controls.target.clone().add(new THREE.Vector3().setFromSpherical(spherical)),
    );
    this.controls.update();
  }

  private addGrid(): void {
    const grid = new THREE.GridHelper(16, 16, COLORS.line, 0xd9d4c8);
    grid.position.y = -1.15;
    this.scene.add(grid);
  }

  private addLinks(): void {
    const material = new THREE.LineDashedMaterial({
      color: COLORS.line,
      dashSize: 0.18,
      gapSize: 0.12,
    });
    for (const [from, to] of [
      ["phone", "relay"],
      ["relay", "laptop"],
    ] as const) {
      const geometry = new THREE.BufferGeometry().setFromPoints([
        POS[from].clone().setY(0.05),
        POS[to].clone().setY(0.05),
      ]);
      const line = new THREE.Line(geometry, material);
      line.computeLineDistances();
      this.scene.add(line);
    }
  }

  private addNode(id: NodeId): void {
    const group = new THREE.Group();
    group.position.copy(POS[id]);

    if (id === "phone") {
      const body = new THREE.Mesh(
        new THREE.BoxGeometry(0.92, 1.7, 0.16),
        new THREE.MeshStandardMaterial({ color: 0xf4f1ea, roughness: 0.72, metalness: 0.04 }),
      );
      const edge = new THREE.LineSegments(
        new THREE.EdgesGeometry(body.geometry),
        new THREE.LineBasicMaterial({ color: COLORS.phone }),
      );
      group.add(body, edge);
    } else if (id === "laptop") {
      const screen = new THREE.Mesh(
        new THREE.BoxGeometry(1.85, 1.15, 0.1),
        new THREE.MeshStandardMaterial({ color: 0xf4f1ea, roughness: 0.72, metalness: 0.04 }),
      );
      screen.position.y = 0.28;
      const base = new THREE.Mesh(
        new THREE.BoxGeometry(2.05, 0.08, 1.15),
        new THREE.MeshStandardMaterial({ color: 0xe7e2d6, roughness: 0.8 }),
      );
      base.position.set(0, -0.38, 0.28);
      const edge = new THREE.LineSegments(
        new THREE.EdgesGeometry(screen.geometry),
        new THREE.LineBasicMaterial({ color: COLORS.laptop }),
      );
      edge.position.copy(screen.position);
      group.add(screen, base, edge);
    } else {
      const body = new THREE.Mesh(
        new THREE.BoxGeometry(1.35, 1.35, 1.35),
        new THREE.MeshStandardMaterial({
          color: 0xe4e0d6,
          roughness: 0.9,
          metalness: 0,
          transparent: true,
          opacity: 0.55,
        }),
      );
      const edge = new THREE.LineSegments(
        new THREE.EdgesGeometry(body.geometry),
        new THREE.LineBasicMaterial({ color: COLORS.relay }),
      );
      group.add(body, edge);
    }

    const label =
      id === "phone"
        ? this.makeLabel("Phone", "iOS / Cellular")
        : id === "laptop"
          ? this.makeLabel("Laptop", "Work VPN")
          : this.makeLabel("Blind relay", "Untrusted passthrough");
    label.position.set(0, id === "relay" ? 1.35 : 1.45, 0);
    group.add(label);
    this.scene.add(group);
  }

  private makeRing(color: number): THREE.Mesh {
    const ring = new THREE.Mesh(
      new THREE.TorusGeometry(1.28, 0.035, 10, 64),
      new THREE.MeshBasicMaterial({
        color,
        transparent: true,
        opacity: 0.18,
      }),
    );
    ring.rotation.x = Math.PI / 2;
    ring.position.y = -0.95;
    return ring;
  }

  private setRing(ring: THREE.Mesh, opacity: number): void {
    const material = ring.material as THREE.MeshBasicMaterial;
    material.opacity = opacity;
  }

  private makeLabel(title: string, subtitle: string): THREE.Sprite {
    const canvas = document.createElement("canvas");
    canvas.width = 512;
    canvas.height = 160;
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      return new THREE.Sprite();
    }
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = "#161616";
    ctx.font = "600 42px Segoe UI, Helvetica, Arial, sans-serif";
    ctx.textAlign = "center";
    ctx.fillText(title, 256, 62);
    ctx.fillStyle = "#5d5a53";
    ctx.font = "28px Segoe UI, Helvetica, Arial, sans-serif";
    ctx.fillText(subtitle, 256, 108);
    const texture = new THREE.CanvasTexture(canvas);
    texture.colorSpace = THREE.SRGBColorSpace;
    const sprite = new THREE.Sprite(
      new THREE.SpriteMaterial({ map: texture, transparent: true, depthWrite: false }),
    );
    sprite.scale.set(2.6, 0.82, 1);
    return sprite;
  }

  private makePulse(): THREE.Mesh {
    return new THREE.Mesh(
      new THREE.SphereGeometry(0.16, 18, 18),
      new THREE.MeshStandardMaterial({ color: COLORS.pulse, roughness: 0.4 }),
    );
  }

  private makePacket(kind: "data" | "replay"): THREE.Group {
    const group = new THREE.Group();
    const body = new THREE.Mesh(
      new THREE.BoxGeometry(0.34, 0.22, 0.22),
      new THREE.MeshStandardMaterial({ color: COLORS.packet, roughness: 0.45 }),
    );
    group.add(body);
    if (kind === "replay") {
      const mark = new THREE.Mesh(
        new THREE.TorusGeometry(0.28, 0.025, 8, 24),
        new THREE.MeshBasicMaterial({ color: COLORS.ink }),
      );
      mark.rotation.x = Math.PI / 2;
      group.add(mark);
    }
    return group;
  }

  private markTampered(packet: THREE.Object3D): void {
    packet.traverse((object) => {
      const mesh = object as THREE.Mesh;
      const material = mesh.material as THREE.MeshStandardMaterial | undefined;
      if (material?.color) {
        material.color.setHex(COLORS.danger);
      }
    });
  }

  private async travel(
    from: NodeId,
    to: NodeId,
    packet: THREE.Object3D,
    tamperAtRelay = false,
  ): Promise<void> {
    this.clearPacket();
    this.packet = packet;
    this.scene.add(packet);

    const start = POS[from].clone().add(new THREE.Vector3(0, 0.55, 0));
    const mid = POS.relay.clone().add(new THREE.Vector3(0, 0.85, 0));
    const end = POS[to].clone().add(new THREE.Vector3(0, 0.55, 0));

    await this.animate(780, (t) => {
      packet.position.copy(quadBezier(start, mid, mid, t));
      packet.rotation.y = t * Math.PI * 0.4;
    });

    if (tamperAtRelay) {
      this.markTampered(packet);
      await this.animate(220, (t) => {
        packet.scale.setScalar(1 + Math.sin(t * Math.PI) * 0.18);
      });
      packet.scale.setScalar(1);
    }

    await this.animate(780, (t) => {
      packet.position.copy(quadBezier(mid, mid, end, t));
      packet.rotation.y = 0.4 * Math.PI + t * Math.PI * 0.4;
    });
  }

  private async rejectAtLaptop(): Promise<void> {
    this.rejectRing.visible = true;
    await this.animate(560, (t) => {
      const scale = 1 + t * 0.55;
      this.rejectRing.scale.setScalar(scale);
      this.setRing(this.rejectRing, 0.95 * (1 - t));
    });
    this.rejectRing.visible = false;
    this.rejectRing.scale.setScalar(1);
    this.setRing(this.rejectRing, 0.18);
  }

  private clearPacket(): void {
    if (!this.packet) return;
    this.scene.remove(this.packet);
    this.packet.traverse((object) => {
      const mesh = object as THREE.Mesh;
      mesh.geometry?.dispose();
      const material = mesh.material;
      if (Array.isArray(material)) material.forEach((entry) => entry.dispose());
      else material?.dispose();
    });
    this.packet = null;
  }

  private clearSession(): void {
    this.clearPacket();
    this.sessionLive = false;
    this.setRing(this.phoneRing, 0.18);
    this.setRing(this.laptopRing, 0.18);
    this.rejectRing.visible = false;
  }

  private animate(duration: number, onFrame: (t: number) => void): Promise<void> {
    return new Promise((resolve) => {
      const started = performance.now();
      const step = (now: number) => {
        if (this.disposed) {
          resolve();
          return;
        }
        const t = Math.min(1, (now - started) / duration);
        onFrame(easeInOut(t));
        if (t < 1) {
          requestAnimationFrame(step);
        } else {
          resolve();
        }
      };
      requestAnimationFrame(step);
    });
  }
}

export function canUseWebGL(): boolean {
  try {
    const canvas = document.createElement("canvas");
    return Boolean(canvas.getContext("webgl2") || canvas.getContext("webgl"));
  } catch {
    return false;
  }
}

function quadBezier(
  a: THREE.Vector3,
  b: THREE.Vector3,
  c: THREE.Vector3,
  t: number,
): THREE.Vector3 {
  const u = 1 - t;
  return new THREE.Vector3(
    u * u * a.x + 2 * u * t * b.x + t * t * c.x,
    u * u * a.y + 2 * u * t * b.y + t * t * c.y,
    u * u * a.z + 2 * u * t * b.z + t * t * c.z,
  );
}

function easeInOut(t: number): number {
  return t < 0.5 ? 2 * t * t : 1 - (-2 * t + 2) ** 2 / 2;
}
