import { existsSync, lstatSync, readlinkSync } from "node:fs";
import { join } from "node:path";

import { Effect } from "effect";

import { holderPrefix } from "../live-mounts";
import type { SandboxSpec } from "../spec";
import { exec } from "../util";
import { GUEST, guestPrefix, type RunnerInput, sandboxEnv } from "./common";

/** Top-level directories that merged-/usr hosts make symlinks into /usr. */
const ROOT_LINKS = ["/bin", "/sbin", "/lib", "/lib64", "/lib32"];

/** Recreate the host's /bin, /lib, /lib64 symlinks (or bind them read-only if they are real dirs). */
export const rootLinkArgs = (): ReadonlyArray<string> =>
  ROOT_LINKS.flatMap((path) => {
    try {
      const stat = lstatSync(path);
      if (stat.isSymbolicLink()) return ["--symlink", readlinkSync(path), path];
      if (stat.isDirectory()) return ["--ro-bind", path, path];
    } catch {
      return [];
    }
    return [];
  });

/** Host /etc entries that are safe to show: TLS roots, the loader cache, the time zone. */
const ETC_RO = [
  "/etc/ssl",
  "/etc/ca-certificates",
  "/etc/pki",
  "/etc/ld.so.cache",
  "/etc/localtime",
  "/etc/nsswitch.conf",
];

/** Build the full bwrap argv for a sandbox. Pure, so tests can check it. */
export const bwrapArgs = (input: RunnerInput): ReadonlyArray<string> => {
  const { paths } = input;
  const args: Array<string> = [
    "bwrap",
    "--unshare-all",
    "--die-with-parent",
    "--new-session",
    "--clearenv",
    "--cap-drop",
    "ALL",
    "--uid",
    String(input.uid),
    "--gid",
    String(input.gid),
    "--hostname",
    "oc-sandbox",
    "--ro-bind",
    "/usr",
    "/usr",
    ...rootLinkArgs(),
    "--proc",
    "/proc",
    "--dev",
    "/dev",
    "--tmpfs",
    "/tmp",
    "--dir",
    "/etc",
  ];
  for (const path of ETC_RO) args.push("--ro-bind-try", path, path);
  for (const name of ["passwd", "group", "hosts", "resolv.conf"]) {
    args.push("--ro-bind", join(paths.root, "etc", name), `/etc/${name}`);
  }
  args.push(
    "--tmpfs",
    input.home,
    "--dir",
    join(input.home, ".cache"),
    "--dir",
    join(input.home, ".local", "share"),
  );
  args.push("--bind", input.workspaceSource, input.workspaceTarget);
  if (input.hostObjects !== undefined) args.push("--ro-bind", input.hostObjects, GUEST.hostObjects);
  args.push("--bind", paths.live, GUEST.live);
  args.push("--bind", paths.out, GUEST.out);
  args.push("--ro-bind", paths.sockDir, GUEST.sockDir);
  args.push("--bind", paths.guestDir, GUEST.guestDir);
  if (input.guestBinary !== undefined && existsSync(input.guestBinary)) {
    args.push("--ro-bind", input.guestBinary, GUEST.guestBinary);
  }
  if (input.opencodeBinary !== undefined && existsSync(input.opencodeBinary)) {
    args.push("--ro-bind", input.opencodeBinary, GUEST.opencode);
  }
  args.push("--ro-bind", paths.config, GUEST.config);
  for (const [name, value] of Object.entries(sandboxEnv(input))) args.push("--setenv", name, value);
  args.push("--chdir", input.workspaceTarget, "--");
  args.push(...guestPrefix(input), ...(input.command ?? input.spec.command));
  return args;
};

/** `systemd-run --user --scope` prefix that puts the sandbox in `oc-sandbox.slice` with limits. */
export const cgroupPrefix = (id: string, spec: SandboxSpec): ReadonlyArray<string> => {
  const props: Array<string> = [];
  if (spec.limits?.memory !== undefined) props.push("-p", `MemoryMax=${spec.limits.memory}`);
  if (spec.limits?.cpu_percent !== undefined)
    props.push("-p", `CPUQuota=${spec.limits.cpu_percent}%`);
  if (spec.limits?.tasks !== undefined) props.push("-p", `TasksMax=${spec.limits.tasks}`);
  return [
    "systemd-run",
    "--user",
    "--scope",
    "--quiet",
    "--collect",
    "--slice=oc-sandbox.slice",
    `--unit=oc-sandbox-${id}-${process.pid}`,
    ...props,
    "--",
  ];
};

/** True when a user systemd manager can create scopes (false in most CI containers). */
export const userSystemdAvailable = () =>
  exec(["systemd-run", "--user", "--scope", "--quiet", "--collect", "--", "true"]).pipe(
    Effect.map((result) => result.code === 0),
  );

/**
 * The full command line: optional cgroup scope, then the live-mount holder namespace, then bwrap.
 * The spawned PID stays the holder (systemd-run --scope and `sh -c exec` both keep it), so the
 * live mount controller can `nsenter` it.
 */
export const bwrapCommand = (input: RunnerInput, options: { readonly cgroup: boolean }) => [
  ...(options.cgroup ? cgroupPrefix(input.id, input.spec) : []),
  ...holderPrefix(input.paths.live),
  ...bwrapArgs(input),
];
