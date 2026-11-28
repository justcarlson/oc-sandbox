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
  ]),
  detail: Schema.String,
}) {}

/**
 * Where live mounts are made. For bwrap, `holderPid` is the process that owns the user and
 * mount namespace that bwrap was started from. For Podman, mounts go through `podman unshare`.
 */
export type MountNamespace =
  | { readonly kind: "bwrap"; readonly holderPid: number }
  | { readonly kind: "podman" };

const SETUP = 'set -e; mount --bind "$1" "$1"; mount --make-rshared "$1"; shift; exec "$@"';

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
    'mountpoint -q "$1" || { mount --bind "$1" "$1"; mount --make-rshared "$1"; }',
    "sh",
    live,
  ]).pipe(Effect.mapError((e) => new MountError({ reason: "no_namespace", detail: e.stderr })));

const enter = (ns: MountNamespace, script: string, args: ReadonlyArray<string>) =>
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
  options: { readonly home?: string } = {},
) =>
  Effect.gen(function* () {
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
    // read-only when it attaches under `live`: bind it at a private staging point, remount it
    // read-only there, then move it into place.
    const stage = join(dirname(live), ".stage", name);
    if (mode === "ro") {
      mkdirSync(dirname(stage), { recursive: true, mode: 0o700 });
      if (isDir) mkdirSync(stage, { recursive: true, mode: 0o755 });
      else writeFileSync(stage, "", { mode: 0o644 });
    }
    const script =
      mode === "ro"
        ? 'set -e; mount --bind "$1" "$3"; mount -o remount,bind,ro "$3"; mount --move "$3" "$2"'
        : 'set -e; mount --bind "$1" "$2"';
    const cleanupStage = () => {
      if (mode !== "ro" || !existsSync(stage)) return;
      if (isDir) rmdirSync(stage);
      else rmSync(stage);
    };
    yield* execOk(
      enter(ns, script, mode === "ro" ? [source, target, stage] : [source, target]),
    ).pipe(
      Effect.tap(() => Effect.sync(cleanupStage)),
      Effect.mapError((e) => {
        cleanupStage();
        rmSync(target, { recursive: false, force: true });
        return new MountError({ reason: "mount_failed", detail: e.stderr.trim() });
      }),
    );
    return { name, host: source, mode } satisfies LiveMount;
  });

/** Lazily unmount `<live>/<name>` (`umount -l`) and remove the mount point. */
export const umount = (ns: MountNamespace, live: string, name: string) =>
  Effect.gen(function* () {
    if (!NAME.test(name)) return yield* new MountError({ reason: "bad_name", detail: name });
    const target = join(live, name);
    if (!existsSync(target)) return yield* new MountError({ reason: "not_mounted", detail: name });
    yield* execOk(enter(ns, 'umount -l "$1"', [target])).pipe(
      Effect.mapError((e) => new MountError({ reason: "mount_failed", detail: e.stderr.trim() })),
    );
    yield* Effect.sync(() => {
      const isDir = statSync(target).isDirectory();
      if (isDir) rmdirSync(target);
      else rmSync(target);
    });
    return name;
  });
