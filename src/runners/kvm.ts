/**
 * The opt-in `tier = "kvm"` runner: one QEMU/KVM microVM per sandbox.
 *
 * ```text
 * host                                           guest (no NIC: `-net none`)
 * ---------------------------------------------  --------------------------------------
 * qemu-img overlay  disk.qcow2  (base untouched) /dev/vda
 * virtiofsd x N | QEMU 9p       ws, out, cfg,    mounted at the paths in the boot manifest
 *                               host
 * socat VSOCK-LISTEN -> sock/{shim,llm,egress,mcp}.sock   <- guest init: UNIX sockets that
 * socat UNIX-LISTEN  <- guest/control.sock                   dial vsock, then oc-sandbox-guest
 * fw_cfg opt/oc-sandbox/boot.json                         <- guest init reads the manifest
 * ```
 *
 * The capability plane, the Git airlock and the guest relay are the same as for bwrap and
 * Podman: the workload only ever sees `127.0.0.1` relays, and the host sockets enforce policy.
 *
 * Guest image contract (the image is yours; oc-sandbox ships none):
 * - Linux with `virtio_blk`, `vsock`, `qemu_fw_cfg` and either `virtiofs` or 9p (`9pnet_virtio`).
 * - `/run/oc-sandbox/bin/oc-sandbox-guest` (the same binary `build-guest` makes) and `socat`.
 * - An init that reads `/sys/firmware/qemu_fw_cfg/by_name/opt/oc-sandbox/boot.json/raw`
 *   (see {@link BootManifest}), mounts each share, bridges the vsock ports with `socat`, runs
 *   `command`, and ends with an `isa-debug-exit` write of `exit_code + 1` (see {@link kvmExitCode}).
 *
 * Live mounts do not work on this tier. virtiofsd and 9p export one file system and do not follow
 * a bind mount made under it after they started, so the guest would never see it. Live mounts
 * and live port grants are refused (`MountError { reason: "unsupported" }`, a denied grant), and
 * a spec with `[[mount]]` or `[ports]` fails at start. Egress, model and MCP grants are policy on
 * the host sockets and work live.
 */
import {
  accessSync,
  constants,
  copyFileSync,
  existsSync,
  mkdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";

import type { Subprocess } from "bun";
import { Effect, Schema } from "effect";

import type { KvmSpec, SandboxSpec } from "../spec";
import { execOk, sha256, which } from "../util";
import { GUEST, type RunnerInput, sandboxEnv } from "./common";

export class KvmError extends Schema.TaggedError<KvmError>()("KvmError", {
  reason: Schema.Literals(["overlay_failed", "helpers_failed"]),
  detail: Schema.String,
}) {}

export const KVM_DEVICE = "/dev/kvm";
export const VHOST_VSOCK_DEVICE = "/dev/vhost-vsock";
export const QEMU_BINARY = "qemu-system-x86_64";

/** Where the host side of the vsock bridges listens, as seen from the guest (`VMADDR_CID_HOST`). */
export const HOST_CID = 2;
/** The workload's control port inside the guest, reached through `guest/control.sock`. */
export const KVM_CONTROL_GUEST_PORT = 4096;
/** The cfg share is read-only; `OPENCODE_CONFIG` points into it. */
export const KVM_GUEST = { cfg: "/run/oc-sandbox/cfg" } as const;

/** A `[kvm]` section with every default applied and every path absolute. */
export type KvmConfig = {
  readonly image: string;
  readonly vcpus: number;
  readonly memory_mb: number;
  readonly kernel?: string;
  readonly initrd?: string;
  readonly virtiofsd?: string;
};

export type ShareTag = "ws" | "out" | "cfg" | "host";

export type KvmShare = {
  readonly tag: ShareTag;
  /** Host directory that is exported. */
  readonly source: string;
  /** Where the guest mounts it. */
  readonly target: string;
  readonly mode: "ro" | "rw";
};

/** The vsock ports that carry each channel. They are random per sandbox; see `kvmPlan`. */
export type KvmPorts = {
  readonly shim: number;
  readonly llm: number;
  readonly egress: number;
  readonly mcp: number;
  readonly control: number;
};

export type KvmPlan = {
  readonly config: KvmConfig;
  /** `paths.root/disk.qcow2`: the per-sandbox copy-on-write overlay. */
  readonly overlay: string;
  readonly cid: number;
  readonly ports: KvmPorts;
  readonly shares: ReadonlyArray<KvmShare>;
  /** `virtiofsd` binary, or `undefined` to use QEMU's built-in 9p. */
  readonly virtiofsd: string | undefined;
  readonly manifest: string;
  readonly cfgDir: string;
};

const absolute = (baseDir: string, path: string) =>
  path.startsWith("/") ? path : join(baseDir, path);

/** Resolve a `[kvm]` section against the spec's directory. `undefined` when no image is set. */
export const resolveKvm = (spec: SandboxSpec, baseDir: string): KvmConfig | undefined => {
  const kvm: KvmSpec | undefined = spec.kvm;
  if (kvm?.image === undefined) return undefined;
  return {
    image: absolute(baseDir, kvm.image),
    vcpus: kvm.vcpus,
    memory_mb: kvm.memory_mb,
    ...(kvm.kernel === undefined ? {} : { kernel: absolute(baseDir, kvm.kernel) }),
    ...(kvm.initrd === undefined ? {} : { initrd: absolute(baseDir, kvm.initrd) }),
    ...(kvm.virtiofsd === undefined ? {} : { virtiofsd: absolute(baseDir, kvm.virtiofsd) }),
  };
};

// ---------------------------------------------------------------------------
// Preflight

export type KvmProbe = {
  readonly exists: (path: string) => boolean;
  readonly usable: (device: string) => boolean;
  readonly which: (name: string) => string | undefined;
};

const readWrite = (path: string) => {
  try {
    accessSync(path, constants.R_OK | constants.W_OK);
    return true;
  } catch {
    return false;
  }
};

export const hostProbe: KvmProbe = { exists: existsSync, usable: readWrite, which };

/**
 * The first reason the spec cannot start on this host, or `undefined`. The detail is a stable
 * token. Order: the spec first (cheap, deterministic), then the host.
 */
export const kvmPreflight = (
  spec: SandboxSpec,
  baseDir: string,
  probe: KvmProbe = hostProbe,
): string | undefined => {
  const config = resolveKvm(spec, baseDir);
  if (config === undefined) return "kvm_image_missing";
  if (!probe.exists(config.image)) return "kvm_image_not_found";
  if (config.kernel !== undefined && !probe.exists(config.kernel)) return "kvm_kernel_not_found";
  if (config.initrd !== undefined && !probe.exists(config.initrd)) return "kvm_initrd_not_found";
  if (spec.mount.length > 0) return "kvm_mounts_unsupported";
  if (spec.ports.inbound.length > 0 || spec.ports.outbound.length > 0)
    return "kvm_ports_unsupported";
  if (spec.gui) return "kvm_gui_unsupported";
  if (!probe.usable(KVM_DEVICE)) return "kvm_device_unavailable";
  if (!probe.usable(VHOST_VSOCK_DEVICE)) return "vhost_vsock_unavailable";
  for (const tool of [QEMU_BINARY, "qemu-img", "socat"]) {
    if (probe.which(tool) === undefined) return `kvm_tool_missing:${tool}`;
  }
  if (config.virtiofsd !== undefined && !probe.exists(config.virtiofsd))
    return "kvm_virtiofsd_not_found";
  return undefined;
};

// ---------------------------------------------------------------------------
// Plan

const baseFormat = (image: string) => (/\.(raw|img)$/i.test(image) ? "raw" : "qcow2");

/**
 * Derive everything that has to be unique per sandbox from a random nonce. Host vsock listeners
 * are shared by every guest on the host, and `socat` cannot filter by peer CID, so the ports are
 * unguessable per sandbox rather than fixed: a guest has no way to learn another sandbox's ports.
 */
export const kvmIdentity = (nonce: string) => {
  const digest = sha256(`oc-sandbox-kvm:${nonce}`);
  const cid = 3 + (Number.parseInt(digest.slice(0, 6), 16) % 0xffffff);
  const base = 1024 + (Number.parseInt(digest.slice(8, 15), 16) % 0x7ffff000);
  const ports: KvmPorts = {
    shim: base,
    llm: base + 1,
    egress: base + 2,
    mcp: base + 3,
    control: base + 4,
  };
  return { cid, ports };
};

export const kvmPlan = (
  input: RunnerInput,
  config: KvmConfig,
  nonce: string,
  probe: Pick<KvmProbe, "which" | "exists"> = hostProbe,
): KvmPlan => {
  const { paths } = input;
  const cfgDir = join(paths.root, "kvm", "cfg");
  const shares: Array<KvmShare> = [
    { tag: "ws", source: input.workspaceSource, target: input.workspaceTarget, mode: "rw" },
    { tag: "out", source: paths.out, target: GUEST.out, mode: "rw" },
    { tag: "cfg", source: cfgDir, target: KVM_GUEST.cfg, mode: "ro" },
  ];
  if (input.hostObjects !== undefined)
    shares.push({
      tag: "host",
      source: input.hostObjects,
      target: GUEST.hostObjects,
      mode: "ro",
    });
  const virtiofsd =
    config.virtiofsd ?? probe.which("virtiofsd") ?? probe.which("/usr/lib/virtiofsd") ?? undefined;
  return {
    config,
    overlay: join(paths.root, "disk.qcow2"),
    ...kvmIdentity(nonce),
    shares,
    virtiofsd: virtiofsd !== undefined && probe.exists(virtiofsd) ? virtiofsd : undefined,
    manifest: join(paths.root, "kvm", "boot.json"),
    cfgDir,
  };
};

// ---------------------------------------------------------------------------
// Pure argv builders

/** `qemu-img` argv for the disposable overlay. The base image is only ever a read-only backing file. */
export const kvmOverlayArgs = (base: string, overlay: string): ReadonlyArray<string> => [
  "qemu-img",
  "create",
  "-f",
  "qcow2",
  "-F",
  baseFormat(base),
  "-b",
  base,
  overlay,
];

export const virtiofsSocket = (input: RunnerInput, tag: ShareTag) =>
  join(input.paths.root, "kvm", `virtiofs-${tag}.sock`);

/** `virtiofsd` argv for one share. It runs unprivileged in its own user namespace. */
export const virtiofsdArgs = (
  binary: string,
  socket: string,
  share: Pick<KvmShare, "source" | "mode">,
): ReadonlyArray<string> => [
  binary,
  `--socket-path=${socket}`,
  `--shared-dir=${share.source}`,
  "--sandbox=namespace",
  "--cache=auto",
  ...(share.mode === "ro" ? ["--readonly"] : []),
];

/** The QEMU devices that export one share to the guest: virtiofs when `virtiofsd` is there, else 9p. */
const shareDevices = (input: RunnerInput, plan: KvmPlan, share: KvmShare): Array<string> =>
  plan.virtiofsd === undefined
    ? [
        "-fsdev",
        `local,id=fs-${share.tag},path=${share.source},security_model=none${share.mode === "ro" ? ",readonly=on" : ""}`,
        "-device",
        `virtio-9p-pci,fsdev=fs-${share.tag},mount_tag=${share.tag}`,
      ]
    : [
        "-chardev",
        `socket,id=char-${share.tag},path=${virtiofsSocket(input, share.tag)}`,
        "-device",
        `vhost-user-fs-pci,chardev=char-${share.tag},tag=${share.tag}`,
      ];

/** Kernel command line for direct boot. The root file system is the whole disk, `/dev/vda`. */
export const KERNEL_APPEND = "console=ttyS0 root=/dev/vda rw panic=-1 quiet";

/**
 * The full `qemu-system-x86_64` argv. No NIC (`-net none`), no default devices, no display, no
 * host environment: the guest gets its identity and command only from the fw_cfg manifest.
 */
export const qemuArgs = (input: RunnerInput, plan: KvmPlan): ReadonlyArray<string> => {
  const { config } = plan;
  const args: Array<string> = [
    QEMU_BINARY,
    "-name",
    `oc-sandbox-${input.id}`,
    "-enable-kvm",
    "-machine",
    "q35",
    "-cpu",
    "host",
    "-m",
    `${config.memory_mb}M`,
    "-smp",
    String(config.vcpus),
    // vhost-user-fs needs guest RAM in shared memory; harmless for 9p.
    "-object",
    `memory-backend-memfd,id=mem,size=${config.memory_mb}M,share=on`,
    "-numa",
    "node,memdev=mem",
    "-nodefaults",
    "-no-user-config",
    "-nographic",
    "-net",
    "none",
    "-no-reboot",
    "-monitor",
    "none",
    "-chardev",
    "stdio,id=con0,signal=off",
    "-serial",
    "chardev:con0",
    "-device",
    "isa-debug-exit,iobase=0xf4,iosize=0x04",
    "-drive",
    `file=${plan.overlay},if=none,id=disk0,format=qcow2,cache=unsafe,discard=unmap`,
    "-device",
    "virtio-blk-pci,drive=disk0",
    "-device",
    `vhost-vsock-pci,guest-cid=${plan.cid}`,
    "-fw_cfg",
    `name=opt/oc-sandbox/boot.json,file=${plan.manifest}`,
  ];
  for (const share of plan.shares) args.push(...shareDevices(input, plan, share));
  if (config.kernel !== undefined) {
    args.push("-kernel", config.kernel);
    if (config.initrd !== undefined) args.push("-initrd", config.initrd);
    args.push("-append", KERNEL_APPEND);
  }
  return args;
};

/**
 * The host side of the vsock bridges, one `socat` argv each. The guest dials the host ports; the
 * host dials the guest control port. Each guest-to-host bridge ends in one of the plane's sockets,
 * so the host enforces the same policy as on the other tiers.
 */
export const bridgeArgs = (
  input: RunnerInput,
  plan: KvmPlan,
): ReadonlyArray<ReadonlyArray<string>> => {
  const { paths } = input;
  const toHost = (name: "shim" | "llm" | "egress" | "mcp") => [
    "socat",
    `VSOCK-LISTEN:${plan.ports[name]},fork,reuseaddr`,
    `UNIX-CONNECT:${join(paths.sockDir, `${name}.sock`)}`,
  ];
  return [
    toHost("shim"),
    toHost("llm"),
    toHost("egress"),
    toHost("mcp"),
    [
      "socat",
      `UNIX-LISTEN:${join(paths.guestDir, "control.sock")},fork,mode=0600,unlink-early`,
      `VSOCK-CONNECT:${plan.cid}:${plan.ports.control}`,
    ],
  ];
};

// ---------------------------------------------------------------------------
// Boot manifest

export type BootManifest = {
  readonly version: 1;
  readonly id: string;
  readonly hostname: string;
  readonly uid: number;
  readonly gid: number;
  readonly home: string;
  readonly workdir: string;
  /** `oc-sandbox-guest` first, then the workload. The guest init runs it as `uid`:`gid`. */
  readonly command: ReadonlyArray<string>;
  readonly env: Readonly<Record<string, string>>;
  /** `virtiofs` or `9p`: how the guest mounts each share. */
  readonly fs: "virtiofs" | "9p";
  readonly mounts: ReadonlyArray<{ tag: string; target: string; mode: "ro" | "rw" }>;
  readonly vsock: {
    readonly host_cid: number;
    readonly guest_cid: number;
    /** Guest dials these host ports, each bridged to the matching UNIX socket under `sock_dir`. */
    readonly ports: Omit<KvmPorts, "control">;
    /**
     * The guest vsock port the host dials (`bridgeArgs` uses the same `plan.ports.control`). The
     * guest bridges it to `guest_dir/control.sock`, which the relay forwards to the workload's
     * local TCP port (`KVM_CONTROL_GUEST_PORT`, 4096).
     */
    readonly control_port: number;
    readonly sock_dir: string;
    readonly guest_dir: string;
  };
};

export const bootManifest = (input: RunnerInput, plan: KvmPlan): BootManifest => {
  const { shim, llm, egress, mcp } = plan.ports;
  const guestDialed = { shim, llm, egress, mcp };
  return {
    version: 1,
    id: input.id,
    hostname: "oc-sandbox",
    uid: input.uid,
    gid: input.gid,
    home: input.home,
    workdir: input.workspaceTarget,
    command: [
      GUEST.guestBinary,
      "--sock-dir",
      GUEST.sockDir,
      "--guest-dir",
      GUEST.guestDir,
      "--",
      ...(input.command ?? input.spec.command),
    ],
    env: { ...sandboxEnv(input), OPENCODE_CONFIG: `${KVM_GUEST.cfg}/opencode.json` },
    fs: plan.virtiofsd === undefined ? "9p" : "virtiofs",
    mounts: plan.shares.map(({ tag, target, mode }) => ({ tag, target, mode })),
    vsock: {
      host_cid: HOST_CID,
      guest_cid: plan.cid,
      ports: guestDialed,
      control_port: plan.ports.control,
      sock_dir: GUEST.sockDir,
      guest_dir: GUEST.guestDir,
    },
  };
};

/**
 * `isa-debug-exit` makes QEMU exit with `(value << 1) | 1`. The guest writes `exit_code + 1`, so
 * QEMU's own failure (exit 1) stays distinct from a workload that exits 0 (QEMU exit 3). A clean
 * guest power-off (0) is success. Workload codes above 126 do not fit and are not representable.
 */
export const kvmExitCode = (qemuCode: number) =>
  qemuCode >= 3 && qemuCode % 2 === 1 ? (qemuCode - 3) / 2 : qemuCode;

// ---------------------------------------------------------------------------
// Lifecycle

/** Write the overlay's directories, the cfg share and the boot manifest. */
export const prepareKvm = (input: RunnerInput, plan: KvmPlan) =>
  Effect.gen(function* () {
    yield* Effect.sync(() => {
      mkdirSync(dirname(plan.manifest), { recursive: true, mode: 0o700 });
      mkdirSync(plan.cfgDir, { recursive: true, mode: 0o755 });
      // The file prepareRuntime wrote: models through llm.sock, MCP through mcp.sock.
      copyFileSync(input.paths.config, join(plan.cfgDir, "opencode.json"));
      writeFileSync(plan.manifest, `${JSON.stringify(bootManifest(input, plan), null, 2)}\n`, {
        mode: 0o600,
      });
    });
    yield* execOk(kvmOverlayArgs(plan.config.image, plan.overlay)).pipe(
      Effect.mapError((e) => new KvmError({ reason: "overlay_failed", detail: e.stderr.trim() })),
    );
  });

/** Start virtiofsd (one per share) and the socat bridges. Returns every helper process. */
export const startKvmHelpers = (input: RunnerInput, plan: KvmPlan) =>
  Effect.gen(function* () {
    const helpers: Array<Subprocess> = [];
    const spawn = (argv: ReadonlyArray<string>) => {
      const child = Bun.spawn([...argv], { stdin: "ignore", stdout: "ignore", stderr: "ignore" });
      helpers.push(child);
      return child;
    };
    const sockets: Array<string> = [];
    if (plan.virtiofsd !== undefined) {
      for (const share of plan.shares) {
        const socket = virtiofsSocket(input, share.tag);
        rmSync(socket, { force: true });
        spawn(virtiofsdArgs(plan.virtiofsd, socket, share));
        sockets.push(socket);
      }
    }
    for (const argv of bridgeArgs(input, plan)) spawn(argv);
    sockets.push(join(input.paths.guestDir, "control.sock"));
    const ready = yield* Effect.promise(async () => {
      for (let i = 0; i < 200; i++) {
        if (helpers.some((helper) => helper.exitCode !== null)) return false;
        if (sockets.every((socket) => existsSync(socket))) return true;
        await Bun.sleep(25);
      }
      return false;
    });
    if (!ready) {
      yield* terminate(helpers);
      return yield* new KvmError({ reason: "helpers_failed", detail: "virtiofsd_or_socat_exited" });
    }
    return helpers;
  });

/** `SIGTERM`, wait up to `graceMs`, then `SIGKILL` whatever is left. Never fails. */
export const terminate = (processes: ReadonlyArray<Subprocess>, graceMs = 5000) =>
  Effect.promise(async () => {
    const alive = () => processes.filter((child) => child.exitCode === null);
    for (const child of alive()) child.kill("SIGTERM");
    await Promise.race([Promise.all(processes.map((child) => child.exited)), Bun.sleep(graceMs)]);
    for (const child of alive()) child.kill("SIGKILL");
    await Promise.all(processes.map((child) => child.exited));
  });

/** Delete the disposable overlay. */
export const removeOverlay = (plan: Pick<KvmPlan, "overlay">) =>
  Effect.sync(() => rmSync(plan.overlay, { force: true }));
