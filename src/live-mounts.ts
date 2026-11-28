import { existsSync, mkdirSync, rmdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

import { Effect, Schema } from "effect";

import { isSensitivePath } from "./security";
import { execOk } from "./util";

export class MountError extends Schema.TaggedError<MountError>()("MountError", {
  reason: Schema.Literals([
    "denied",
    "missing",
    "bad_name",
    "exists",
    "not_mounted",
    "mount_failed",
    "no_namespace",
    "unsupported",
  ]),
  detail: Schema.String,
}) {}

/**
 * Where live mounts are made. For bwrap, `holderPid` is the process that owns the user and
 * mount namespace that bwrap was started from. For Podman, mounts go through `podman unshare`.
 *
 * A `kvm` guest has no live mounts. The host could bind a path under an exported `live/`
 * directory, but virtiofsd (and QEMU's 9p) serve one file system and do not follow a mount made
 * after they started: the guest would never see it, and a read-only remount would not carry over.
 * Every mount there fails with `MountError { reason: "unsupported" }` instead of looking like it
 * worked.
 */
export type MountNamespace =
  | { readonly kind: "bwrap"; readonly holderPid: number }
  | { readonly kind: "podman" }
  | { readonly kind: "kvm" };

type HostNamespace = Exclude<MountNamespace, { readonly kind: "kvm" }>;

const SETUP = 'set -e; mount -n --bind "$1" "$1"; mount -n --make-rshared "$1"; shift; exec "$@"';

/**
 * Prefix that starts a runner inside a fresh unprivileged user + mount namespace where `live`
 * is an `rshared` mount point. The runner's own namespace becomes its slave, so later bind
 * mounts under `live` propagate in, and lazy unmounts propagate out, with no restart and no FUSE.
 */
export const holderPrefix = (live: string): ReadonlyArray<string> => [
  "unshare",
  "-Ur",
  "-m",
  "--propagation",
  "unchanged",
  "sh",
  "-c",
  SETUP,
  "oc-sandbox-holder",
  live,
];

/** One-time Podman setup: make `live` an rshared mount inside the rootless Podman namespace. */
export const preparePodmanLive = (live: string) =>
  execOk([
    "podman",
    "unshare",
    "sh",
    "-c",
    'mountpoint -q "$1" || { mount -n --bind "$1" "$1"; mount -n --make-rshared "$1"; }',
    "sh",
    live,
  ]).pipe(Effect.mapError((e) => new MountError({ reason: "no_namespace", detail: e.stderr })));

const enter = (ns: HostNamespace, script: string, args: ReadonlyArray<string>) =>
  ns.kind === "bwrap"
    ? [
        "nsenter",
        "-U",
        "-m",
        "-t",
        String(ns.holderPid),
        "--preserve-credentials",
        "sh",
        "-c",
        script,
        "sh",
        ...args,
      ]
    : ["podman", "unshare", "sh", "-c", script, "sh", ...args];

/**
 * `mount --move` fails with EINVAL when the moved mount sits under a shared parent, and the
 * staging directory's parent can be shared (for example `/run/user/<uid>` on Ubuntu). So the
 * staging directory ($4) is first made a private mount of its own.
 *
 * Every mount and umount here passes `-n`: inside the user namespace libmount runs as uid 0 and
 * tries to update the host's root-owned `/run/mount/utab` after the syscall, and fails the
 * command even though the mount worked (seen on Ubuntu, where utab exists).
 */
export const RO_SCRIPT =
  'set -e; mountpoint -q "$4" || { mount -n --bind "$4" "$4"; mount -n --make-private "$4"; }; ' +
  'mount -n --bind "$1" "$3"; mount -n -o remount,bind,ro "$3"; mount -n --move "$3" "$2"';
const RW_SCRIPT = 'set -e; mount -n --bind "$1" "$2"';

/** Remove an empty mount point; never throws, so cleanup cannot turn an error into a defect. */
export const removeMountPoint = (path: string, isDir: boolean) => {
  try {
    if (isDir) rmdirSync(path);
    else rmSync(path, { force: true });
    return true;
  } catch {
    return false;
  }
};

const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export type LiveMount = {
  readonly name: string;
  readonly host: string;
  readonly mode: "ro" | "rw";
};

/** Bind `hostPath` at `<live>/<name>` inside a running sandbox (seen there as `/mnt/live/<name>`). */
export const mount = (
  ns: MountNamespace,
  live: string,
  hostPath: string,
  name: string,
  mode: "ro" | "rw",
  options: { readonly home?: string; readonly stageDir?: string } = {},
) =>
  Effect.gen(function* () {
    if (ns.kind === "kvm") return yield* new MountError({ reason: "unsupported", detail: "kvm" });
    if (!NAME.test(name)) return yield* new MountError({ reason: "bad_name", detail: name });
    const source = resolve(hostPath);
    if (isSensitivePath(source, options))
      return yield* new MountError({ reason: "denied", detail: "sensitive_path" });
    if (!existsSync(source))
      return yield* new MountError({ reason: "missing", detail: "host_path" });
    const target = join(live, name);
    if (existsSync(target)) return yield* new MountError({ reason: "exists", detail: name });
    const isDir = statSync(source).isDirectory();
    if (isDir) mkdirSync(target, { mode: 0o755 });
    else writeFileSync(target, "", { mode: 0o644 });
    // Remount flags do not propagate to slave copies, so a read-only mount must already be
    // read-only when it attaches under `live`: bind it at a staging point, remount it read-only
    // there, then move it into place.
    const stageDir = options.stageDir ?? join(dirname(live), ".stage");
    const stage = join(stageDir, name);
    if (mode === "ro") {
      mkdirSync(stageDir, { recursive: true, mode: 0o700 });
      if (isDir) mkdirSync(stage, { recursive: true, mode: 0o755 });
      else writeFileSync(stage, "", { mode: 0o644 });
    }
    yield* execOk(
      enter(
        ns,
        mode === "ro" ? RO_SCRIPT : RW_SCRIPT,
        mode === "ro" ? [source, target, stage, stageDir] : [source, target],
      ),
    ).pipe(
      Effect.ensuring(Effect.sync(() => mode === "ro" && removeMountPoint(stage, isDir))),
      Effect.mapError((e) => {
        removeMountPoint(target, isDir);
        return new MountError({ reason: "mount_failed", detail: e.stderr.trim() });
      }),
    );
    return { name, host: source, mode } satisfies LiveMount;
  });

/** Lazily unmount `<live>/<name>` (`umount -l`) and remove the mount point. */
export const umount = (ns: MountNamespace, live: string, name: string) =>
  Effect.gen(function* () {
    if (ns.kind === "kvm") return yield* new MountError({ reason: "unsupported", detail: "kvm" });
    if (!NAME.test(name)) return yield* new MountError({ reason: "bad_name", detail: name });
    const target = join(live, name);
    if (!existsSync(target)) return yield* new MountError({ reason: "not_mounted", detail: name });
    yield* execOk(enter(ns, 'umount -n -l "$1"', [target])).pipe(
      Effect.mapError((e) => new MountError({ reason: "mount_failed", detail: e.stderr.trim() })),
    );
    yield* Effect.sync(() => {
      let isDir = true;
      try {
        isDir = statSync(target).isDirectory();
      } catch {
        return;
      }
      removeMountPoint(target, isDir);
    });
    return name;
  });
