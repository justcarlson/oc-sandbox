import {
  chmodSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  rmSync,
  statSync,
} from "node:fs";
import { homedir, constants as osConstants } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import type { Subprocess } from "bun";
import { Cause, Effect, Fiber, Schema } from "effect";

import { type Materialized, materialize } from "./airlock";
import { type SandboxRecord, writeRecord } from "./control";
import {
  type LiveMount,
  type MountNamespace,
  mount,
  preparePodmanLive,
  umount,
} from "./live-mounts";
import { bwrapCommand, cgroupPrefix, userSystemdAvailable } from "./runners/bwrap";
import { GUEST, prepareRuntime, type RunnerInput } from "./runners/common";
import {
  type KvmPlan,
  kvmExitCode,
  kvmPlan,
  kvmPreflight,
  prepareKvm,
  qemuArgs,
  removeOverlay,
  resolveKvm,
  startKvmHelpers,
  terminate,
} from "./runners/kvm";
import { ensureImage, podmanArgs } from "./runners/podman";
import { isBlockedMcpTool, isSensitivePath, isSensitivePort } from "./security";
import { type Plane, PolicyStore, startPlane } from "./socket-plane";
import {
  type CapabilityPolicy,
  type GrantKind,
  type GrantRecord,
  type SandboxSpec,
  runnerFor,
} from "./spec";
import { hash64, withWideEvent } from "./telemetry";
import { nowIso, parseTtl, runId, sandboxPaths, sha256, stateHome, which } from "./util";

export class SupervisorError extends Schema.TaggedError<SupervisorError>()("SupervisorError", {
  reason: Schema.Literals(["denied", "spawn_failed", "boot_timeout", "bad_request", "unsupported"]),
  detail: Schema.String,
}) {}

/** The sandbox command ended with a non-zero code. */
export class SandboxExit extends Schema.TaggedError<SandboxExit>()("SandboxExit", {
  code: Schema.Number,
}) {}

export class SandboxTimeout extends Schema.TaggedError<SandboxTimeout>()("SandboxTimeout", {
  after_ms: Schema.Number,
}) {}

/** Find the guest relay binary: env, state dir, next to this binary, then the repo `dist/`. */
export const findGuestBinary = (): string | undefined => {
  const candidates = [
    process.env["OC_SANDBOX_GUEST"],
    join(stateHome(), "bin", "oc-sandbox-guest"),
    join(dirname(process.execPath), "oc-sandbox-guest"),
    join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "oc-sandbox-guest"),
  ];
  return candidates.find((path): path is string => path !== undefined && existsSync(path));
};

export const policyFromSpec = (spec: SandboxSpec): CapabilityPolicy => ({
  models: [...(spec.llm?.models ?? [])],
  llm_paths: [...(spec.llm?.paths ?? [])],
  egress_domains: [...spec.egress.domains],
  mcp_tools: (spec.mcp?.tools ?? []).filter((tool) => !isBlockedMcpTool(tool)),
  ports_in: [...spec.ports.inbound],
  ports_out: spec.ports.outbound.filter((port) => !isSensitivePort(port)),
});

export type UpOptions = {
  readonly spec: SandboxSpec;
  /** Directory the spec's relative paths resolve against. */
  readonly baseDir: string;
  readonly id?: string;
  readonly slot?: string;
  readonly threadId?: string;
  readonly parentRunId?: string;
  readonly command?: ReadonlyArray<string>;
  /** Inherit stdio (for `run`). Otherwise output goes to the sandbox log file. */
  readonly attach?: boolean;
  readonly timeoutMs?: number;
  /** `access.serverPassword` is the sandbox's OpenCode server password. Keep it out of logs. */
  readonly onReady?: (
    record: SandboxRecord,
    plane: Plane,
    access: { readonly serverPassword: string },
  ) => void;
  readonly eventsPath?: string;
};

type ActiveGrant = {
  readonly record: GrantRecord;
  readonly undo: Effect.Effect<void>;
  expiry?: Fiber.Fiber<unknown, unknown>;
};

const grantMode = (kind: GrantKind, mode: string | undefined) => {
  switch (kind) {
    case "mount":
      return mode === "rw" ? "rw" : "ro";
    case "tool_bin":
      return "ro";
    case "port_in":
      return "in";
    case "port_out":
      return "out";
    case "egress":
    case "model":
    case "tool_mcp":
      return "allowlist";
    default:
      return "other";
  }
};

const GRANT_KINDS: ReadonlyArray<GrantKind> = [
  "mount",
  "port_in",
  "port_out",
  "tool_bin",
  "tool_mcp",
  "egress",
  "model",
  "env",
];

const asString = (value: unknown) => (typeof value === "string" ? value : undefined);

const readPeakRss = (cgroupPath: string | undefined) => {
  if (cgroupPath === undefined) return undefined;
  try {
    return Number(readFileSync(join("/sys/fs/cgroup", cgroupPath, "memory.peak"), "utf8").trim());
  } catch {
    return undefined;
  }
};

const cgroupOf = (pid: number) => {
  try {
    const line = readFileSync(`/proc/${pid}/cgroup`, "utf8")
      .split("\n")
      .find((l) => l.startsWith("0::"));
    return line?.slice(3);
  } catch {
    return undefined;
  }
};

/**
 * Start a sandbox and supervise it until its command exits. Emits one `sandbox.run` event at the
 * end and one `sandbox.grant` event per grant change. Returns the command's exit code.
 */
export const up = (options: UpOptions) => {
  const spec = options.spec;
  const id = options.id ?? `${spec.name}-${runId().slice(0, 8)}`;
  const run = runId();
  const tier = runnerFor(spec);
  return withWideEvent(
    "sandbox.run",
    {
      run_id: run,
      parent_run_id: options.parentRunId ?? "",
      slot: options.slot ?? "",
      thread_hash: hash64(options.threadId ?? ""),
      tier,
      spec_sha256: sha256(JSON.stringify(spec)),
      boot_ms: 0,
      peak_rss_bytes: 0,
      grants_allowed_count: 0,
      grants_denied_count: 0,
      land_result: "none",
      tripwire_count: 0,
      metrics: {},
    },
    (fields) =>
      Effect.gen(function* () {
        // Fail before any state exists when `tier = "kvm"` cannot start on this host.
        if (tier === "kvm") {
          const problem = kvmPreflight(spec, options.baseDir);
          if (problem !== undefined)
            return yield* new SupervisorError({ reason: "unsupported", detail: problem });
        }
        const paths = sandboxPaths(id);
        const home = homedir();
        const workspaceTarget = resolve(options.baseDir, spec.workspace);
        if (isSensitivePath(workspaceTarget, { home })) {
          return yield* new SupervisorError({ reason: "denied", detail: "workspace_sensitive" });
        }
        for (const entry of spec.mount) {
          if (isSensitivePath(resolve(options.baseDir, entry.host), { home })) {
            return yield* new SupervisorError({
              reason: "denied",
              detail: `mount_sensitive:${entry.as}`,
            });
          }
        }
        rmSync(paths.root, { recursive: true, force: true });
        mkdirSync(paths.root, { recursive: true, mode: 0o700 });

        let materialized: Materialized | undefined;
        let workspaceSource = workspaceTarget;
        if (spec.airlock) {
          rmSync(paths.workspace, { recursive: true, force: true });
          mkdirSync(dirname(paths.workspace), { recursive: true, mode: 0o700 });
          const isRepo = existsSync(join(workspaceTarget, ".git"));
          if (isRepo) {
            materialized = yield* materialize(workspaceTarget, paths.workspace);
          } else {
            // Not a Git repo: nothing can land, so start from an empty private directory.
            mkdirSync(paths.workspace, { recursive: true, mode: 0o700 });
          }
          workspaceSource = paths.workspace;
        }

        // The sandbox's own OpenCode server password. It goes into the sandbox env and to `onReady`
        // only: never into the record, a log or telemetry.
        const serverPassword = runId();
        const guestBinary = findGuestBinary();
        const opencodeBinary = existsSync(spec.opencode) ? spec.opencode : which("opencode");
        const input: RunnerInput = {
          id,
          spec,
          paths,
          workspaceTarget,
          workspaceSource,
          home,
          uid: process.getuid?.() ?? 1000,
          gid: process.getgid?.() ?? 1000,
          serverPassword,
          ...(materialized === undefined ? {} : { hostObjects: materialized.hostObjects }),
          ...(guestBinary === undefined ? {} : { guestBinary }),
          ...(opencodeBinary === undefined ? {} : { opencodeBinary }),
          ...(options.command === undefined ? {} : { command: options.command }),
        };
        yield* Effect.sync(() => prepareRuntime(input));

        const policy = new PolicyStore(policyFromSpec(spec));
        const mcpUrl = spec.mcp?.upstream;
        const plane = yield* startPlane({
          sockDir: paths.sockDir,
          guestDir: paths.guestDir,
          policy,
          ...(spec.llm === undefined ? {} : { llm: spec.llm }),
          ...(mcpUrl === undefined ? {} : { mcpUpstream: { url: mcpUrl, headers: {} } }),
        });

        // Podman has its own cgroup flags; bwrap and QEMU run inside a systemd scope when one exists.
        const cgroup = tier === "podman" ? false : yield* userSystemdAvailable();
        let argv: ReadonlyArray<string>;
        let kvm: KvmPlan | undefined;
        let helpers: ReadonlyArray<Subprocess> = [];
        if (tier === "bwrap") {
          argv = bwrapCommand(input, { cgroup });
        } else if (tier === "kvm") {
          const config = resolveKvm(spec, options.baseDir);
          if (config === undefined)
            return yield* new SupervisorError({
              reason: "unsupported",
              detail: "kvm_image_missing",
            });
          kvm = kvmPlan(input, config, run);
          const plan = kvm;
          yield* prepareKvm(input, plan).pipe(
            Effect.mapError(
              (e) => new SupervisorError({ reason: "spawn_failed", detail: e.detail }),
            ),
            Effect.tapError(() => removeOverlay(plan)),
          );
          helpers = yield* startKvmHelpers(input, plan).pipe(
            Effect.mapError(
              (e) => new SupervisorError({ reason: "spawn_failed", detail: e.detail }),
            ),
            Effect.tapError(() => removeOverlay(plan)),
          );
          argv = [...(cgroup ? cgroupPrefix(id, spec) : []), ...qemuArgs(input, plan)];
        } else {
          yield* preparePodmanLive(paths.live);
          argv = podmanArgs(input, yield* ensureImage(spec));
        }

        const logPath = join(stateHome(), "logs", `${id}.log`);
        mkdirSync(dirname(logPath), { recursive: true, mode: 0o700 });
        const logFd = options.attach === true ? undefined : openSync(logPath, "a", 0o600);
        const bootStart = Date.now();
        const child: Subprocess = yield* Effect.try({
          try: () =>
            Bun.spawn([...argv], {
              stdin: options.attach === true ? "inherit" : "ignore",
              stdout: logFd ?? "inherit",
              stderr: logFd ?? "inherit",
              env: { ...process.env, LANG: "C.UTF-8" },
            }),
          catch: (error) => new SupervisorError({ reason: "spawn_failed", detail: String(error) }),
        }).pipe(
          Effect.tapError(() =>
            terminate(helpers).pipe(
              Effect.andThen(
                Effect.sync(() =>
                  kvm === undefined ? undefined : rmSync(kvm.overlay, { force: true }),
                ),
              ),
            ),
          ),
        );
        const ns: MountNamespace =
          tier === "bwrap"
            ? { kind: "bwrap", holderPid: child.pid }
            : tier === "kvm"
              ? { kind: "kvm" }
              : { kind: "podman" };
        // Resolved once the holder is in its scope (systemd-run moves the PID after spawn).
        let cgroupPath: string | undefined;
        const resolveCgroup = () => {
          if (!cgroup || cgroupPath !== undefined) return;
          const path = cgroupOf(child.pid);
          if (path?.includes("oc-sandbox.slice/")) cgroupPath = path;
        };
        let peakRss = 0;
        const sampler = setInterval(() => {
          resolveCgroup();
          peakRss = Math.max(peakRss, readPeakRss(cgroupPath) ?? 0);
        }, 1000);

        const grants = new Map<string, ActiveGrant>();
        const mounts = new Map<string, LiveMount>();
        let allowed = 0;
        let deniedGrants = 0;

        // Wait for the holder namespace to make `live` a shared mount before any live mount.
        yield* Effect.promise(async () => {
          for (let i = 0; i < 100; i++) {
            if (tier !== "bwrap" || existsSync(`/proc/${child.pid}/ns/mnt`)) {
              const mountinfo = tier === "bwrap" ? safeRead(`/proc/${child.pid}/mountinfo`) : "x";
              if (tier !== "bwrap" || mountinfo.includes(` ${paths.live} `)) return;
            }
            if (child.exitCode !== null) return;
            await Bun.sleep(20);
          }
        });
        resolveCgroup();

        const record: SandboxRecord = {
          id,
          run_id: run,
          supervisor_pid: process.pid,
          runner: tier,
          ...(tier === "bwrap" ? { holder_pid: child.pid } : {}),
          ...(options.slot === undefined ? {} : { slot: options.slot }),
          t3_mcp: spec.t3_mcp,
          host_socket: paths.hostSocket,
          control_socket: join(paths.guestDir, "control.sock"),
          runtime_dir: paths.root,
          workspace_target: workspaceTarget,
          workspace_source: workspaceSource,
          airlock: spec.airlock,
          ...(materialized === undefined
            ? {}
            : { host_repo: materialized.hostRepo, base_commit: materialized.baseCommit }),
          log: logPath,
          started_at: nowIso(),
          status: "starting",
        };

        const emitGrant = (
          grant: {
            id: string;
            kind: GrantKind;
            value: string;
            mode?: string | undefined;
            ttlMs?: number | undefined;
          },
          action: "allow" | "revoke" | "deny" | "expire",
          body: Effect.Effect<unknown, unknown>,
        ) =>
          withWideEvent(
            "sandbox.grant",
            {
              run_id: run,
              grant_id: grant.id,
              grant_kind: grant.kind,
              action,
              mode: grantMode(grant.kind, grant.mode),
              target_hash: hash64(grant.value),
              sensitive_override: 0,
              ttl_seconds: Math.round((grant.ttlMs ?? 0) / 1000),
            },
            (f) =>
              action === "deny"
                ? Effect.sync(() => {
                    (f as Record<string, unknown>)["outcome"] = "denied";
                  })
                : body,
            options.eventsPath === undefined ? {} : { path: options.eventsPath },
          );

        const revoke = (grantId: string, action: "revoke" | "expire") =>
          Effect.gen(function* () {
            const active = grants.get(grantId);
            if (active === undefined)
              return yield* new SupervisorError({ reason: "bad_request", detail: "unknown_grant" });
            grants.delete(grantId);
            if (active.expiry !== undefined && action === "revoke")
              yield* Fiber.interrupt(active.expiry);
            yield* emitGrant(
              {
                id: grantId,
                kind: active.record.kind,
                value: active.record.value,
                mode: active.record.mode,
              },
              action,
              active.undo,
            );
            return active.record;
          });

        const deny = (kind: GrantKind, value: string, detail: string) =>
          Effect.gen(function* () {
            deniedGrants += 1;
            fields.grants_denied_count = deniedGrants;
            yield* emitGrant({ id: `g${runId().slice(0, 12)}`, kind, value }, "deny", Effect.void);
            return yield* new SupervisorError({ reason: "denied", detail });
          });

        const allow = (params: Record<string, unknown>) =>
          Effect.gen(function* () {
            const kind = asString(params["kind"]) as GrantKind | undefined;
            const value = asString(params["value"]);
            if (
              kind === undefined ||
              !GRANT_KINDS.includes(kind) ||
              value === undefined ||
              value === ""
            ) {
              return yield* new SupervisorError({
                reason: "bad_request",
                detail: "kind_and_value_required",
              });
            }
            const ttlText = asString(params["ttl"]);
            const ttlMs = ttlText === undefined ? undefined : parseTtl(ttlText);
            if (ttlText !== undefined && ttlMs === undefined) {
              return yield* new SupervisorError({ reason: "bad_request", detail: "bad_ttl" });
            }
            const mode = asString(params["mode"]) === "rw" ? "rw" : "ro";
            const grantId = `g${runId().slice(0, 12)}`;
            let undo: Effect.Effect<void> = Effect.void;
            let as: string | undefined;
            let extra: Record<string, unknown> = {};
            const port = Number(value);

            // A KVM guest has no live mounts or live port tunnels; see `runners/kvm.ts`.
            if (
              tier === "kvm" &&
              (kind === "mount" || kind === "tool_bin" || kind === "port_in" || kind === "port_out")
            ) {
              return yield* deny(kind, value, "unsupported_on_kvm");
            }

            switch (kind) {
              case "mount":
              case "tool_bin": {
                const host = resolve(
                  options.baseDir,
                  value.startsWith("~/") ? join(home, value.slice(2)) : value,
                );
                if (isSensitivePath(host, { home }))
                  return yield* deny(kind, value, "sensitive_path");
                if (kind === "tool_bin" && (!existsSync(host) || !statSync(host).isFile())) {
                  return yield* new SupervisorError({
                    reason: "bad_request",
                    detail: "tool_bin_not_a_file",
                  });
                }
                as = asString(params["as"]) ?? basename(host);
                const name = as;
                // Tool binaries go under live/bin, which is on the guest PATH.
                const liveDir = kind === "tool_bin" ? join(paths.live, "bin") : paths.live;
                const key = kind === "tool_bin" ? `bin/${name}` : name;
                const mounted = yield* emitGrant(
                  {
                    id: grantId,
                    kind,
                    value: host,
                    mode: kind === "tool_bin" ? "ro" : mode,
                    ttlMs,
                  },
                  "allow",
                  mount(ns, liveDir, host, name, kind === "tool_bin" ? "ro" : mode, {
                    home,
                    stageDir: join(dirname(paths.live), ".stage"),
                  }),
                );
                mounts.set(key, mounted as LiveMount);
                undo = umount(ns, liveDir, name).pipe(
                  Effect.tap(() => Effect.sync(() => mounts.delete(key))),
                  Effect.ignore,
                );
                extra = { path: `${GUEST.live}/${key}` };
                break;
              }
              case "port_in":
              case "port_out": {
                if (!Number.isInteger(port) || port < 1 || port > 65535) {
                  return yield* new SupervisorError({ reason: "bad_request", detail: "bad_port" });
                }
                if (kind === "port_out" && isSensitivePort(port))
                  return yield* deny(kind, value, "sensitive_port");
                const key = kind === "port_in" ? "ports_in" : "ports_out";
                policy.update((p) => ({ ...p, [key]: [...new Set([...p[key], port])] }));
                const opened = yield* emitGrant(
                  { id: grantId, kind, value, ttlMs },
                  "allow",
                  kind === "port_in" ? plane.openPortIn(port) : plane.openPortOut(port),
                ).pipe(
                  Effect.tapError(() =>
                    Effect.sync(() =>
                      policy.update((p) => ({ ...p, [key]: p[key].filter((x) => x !== port) })),
                    ),
                  ),
                );
                undo = Effect.sync(() =>
                  policy.update((p) => ({ ...p, [key]: p[key].filter((x) => x !== port) })),
                ).pipe(Effect.andThen(plane.closePort(kind === "port_in" ? "in" : "out", port)));
                extra = kind === "port_in" ? { host_port: opened } : { guest_port: port };
                break;
              }
              case "egress":
              case "model":
              case "tool_mcp": {
                if (kind === "tool_mcp" && isBlockedMcpTool(value))
                  return yield* deny(kind, value, "blocked_tool");
                if (
                  kind === "egress" &&
                  !/^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(
                    value,
                  )
                ) {
                  return yield* deny(kind, value, "bad_domain");
                }
                const key =
                  kind === "egress" ? "egress_domains" : kind === "model" ? "models" : "mcp_tools";
                yield* emitGrant(
                  { id: grantId, kind, value, ttlMs },
                  "allow",
                  Effect.sync(() =>
                    policy.update((p) => ({ ...p, [key]: [...new Set([...p[key], value])] })),
                  ),
                );
                undo = Effect.sync(() => {
                  policy.update((p) => ({ ...p, [key]: p[key].filter((x) => x !== value) }));
                });
                break;
              }
              case "env":
                return yield* deny(kind, value, "env_requires_restart");
            }

            allowed += 1;
            fields.grants_allowed_count = allowed;
            const grantRecord: GrantRecord = {
              id: grantId,
              kind,
              value,
              granted_at: nowIso(),
              ...(as === undefined ? {} : { as }),
              ...(kind === "mount" || kind === "tool_bin"
                ? { mode: kind === "tool_bin" ? ("ro" as const) : mode }
                : {}),
              ...(ttlMs === undefined
                ? {}
                : { expires_at: new Date(Date.now() + ttlMs).toISOString() }),
            };
            const active: ActiveGrant = { record: grantRecord, undo };
            grants.set(grantId, active);
            if (ttlMs !== undefined) {
              active.expiry = Effect.runFork(
                Effect.sleep(ttlMs).pipe(Effect.andThen(revoke(grantId, "expire")), Effect.ignore),
              );
            }
            return { ...grantRecord, ...extra };
          });

        const findMountGrant = (name: string) =>
          [...grants.values()].find(
            (g) =>
              (g.record.kind === "mount" || g.record.kind === "tool_bin") && g.record.as === name,
          );

        const status = () => ({
          ...record,
          status: child.exitCode === null ? "running" : "exited",
          guest_connected: plane.guestConnected(),
          policy: policy.get(),
          grants: [...grants.values()].map((g) => g.record),
          mounts: [...mounts.values()],
          egress_denied_count: plane.deniedCount(),
        });

        let stopRequested = false;
        const exitCode = () =>
          child.exitCode === null
            ? typeof child.signalCode === "string"
              ? 128 + (osConstants.signals[child.signalCode] ?? 0)
              : -1
            : tier === "kvm"
              ? kvmExitCode(child.exitCode)
              : child.exitCode;
        const stop = () => {
          if (child.exitCode !== null) return;
          child.kill("SIGTERM");
          setTimeout(() => {
            if (child.exitCode === null) child.kill("SIGKILL");
          }, 5000).unref();
        };

        const handle = (request: {
          method?: unknown;
          params?: unknown;
        }): Effect.Effect<unknown, unknown> => {
          const params = (
            typeof request.params === "object" && request.params !== null ? request.params : {}
          ) as Record<string, unknown>;
          switch (request.method) {
            case "status":
              return Effect.sync(status);
            case "grants":
              return Effect.sync(() => [...grants.values()].map((g) => g.record));
            case "allow":
              return allow(params);
            case "revoke": {
              const grantId = asString(params["grant_id"]);
              return grantId === undefined
                ? Effect.fail(
                    new SupervisorError({ reason: "bad_request", detail: "grant_id_required" }),
                  )
                : revoke(grantId, "revoke");
            }
            case "mount":
              return allow({ ...params, kind: "mount", value: params["host"] });
            case "umount": {
              const name = asString(params["name"]) ?? "";
              const grant = findMountGrant(name);
              return grant === undefined
                ? Effect.fail(new SupervisorError({ reason: "bad_request", detail: "not_mounted" }))
                : revoke(grant.record.id, "revoke");
            }
            case "set_mcp_upstream": {
              if (spec.t3_mcp !== "allowlist") {
                return Effect.fail(
                  new SupervisorError({ reason: "denied", detail: "t3_mcp_none" }),
                );
              }
              const url = asString(params["url"]);
              const headers = (params["headers"] ?? {}) as Record<string, string>;
              return Effect.sync(() => {
                plane.setMcpUpstream(url === undefined ? undefined : { url, headers });
                return { mcp_url: `http://127.0.0.1:18773/mcp` };
              });
            }
            case "down":
              return Effect.sync(() => {
                stopRequested = true;
                stop();
                return { stopping: true };
              });
            default:
              return Effect.fail(
                new SupervisorError({ reason: "bad_request", detail: "unknown_method" }),
              );
          }
        };

        const control = serveControl(paths.hostSocket, handle);
        yield* Effect.sync(() => writeRecord(record));

        // Apply the spec's mounts as live grants so they can be revoked like any other.
        for (const entry of spec.mount) {
          yield* allow({ kind: "mount", value: entry.host, as: entry.as, mode: entry.mode }).pipe(
            Effect.catch((error) =>
              Effect.sync(() =>
                console.error(`oc-sandbox: mount ${entry.as} failed: ${String(error)}`),
              ),
            ),
          );
        }

        // Boot: wait for the guest relay to dial shim.sock (only when a guest binary is mounted, or
        // always for a KVM guest, whose image carries it), open the spec's port tunnels as live
        // grants, then release the workload. A VM takes longer to boot than a namespace.
        const guestExpected = tier === "kvm" || guestBinary !== undefined;
        if (guestExpected) {
          const attempts = tier === "kvm" ? 4800 : 600;
          yield* Effect.promise(async () => {
            for (let i = 0; i < attempts && !plane.guestConnected() && child.exitCode === null; i++)
              await Bun.sleep(25);
          });
          const specPorts = [
            ...spec.ports.inbound.map((port) => ({ kind: "port_in", port })),
            ...spec.ports.outbound.map((port) => ({ kind: "port_out", port })),
          ];
          for (const { kind, port } of specPorts) {
            yield* allow({ kind, value: String(port) }).pipe(
              Effect.catch((error) =>
                Effect.sync(() =>
                  console.error(`oc-sandbox: ${kind} ${port} failed: ${String(error)}`),
                ),
              ),
            );
          }
          if (!(yield* plane.release()))
            yield* Effect.sync(() => console.error("oc-sandbox: guest did not confirm start"));
        }
        fields.boot_ms = Date.now() - bootStart;
        const running: SandboxRecord = { ...record, status: "running" };
        yield* Effect.sync(() => writeRecord(running));
        options.onReady?.(running, plane, { serverPassword });

        const exited: Effect.Effect<number> = Effect.promise(() => child.exited);
        const rawCode = yield* (
          options.timeoutMs === undefined
            ? exited
            : exited.pipe(
                Effect.timeoutOrElse({
                  duration: options.timeoutMs,
                  orElse: () =>
                    Effect.sync(stop).pipe(
                      Effect.andThen(Effect.promise(() => child.exited)),
                      Effect.andThen(
                        Effect.fail(new SandboxTimeout({ after_ms: options.timeoutMs ?? 0 })),
                      ),
                    ),
                }),
              )
        ).pipe(
          Effect.onInterrupt(() =>
            Effect.sync(stop).pipe(Effect.andThen(Effect.promise(() => child.exited))),
          ),
          Effect.ensuring(
            Effect.gen(function* () {
              clearInterval(sampler);
              for (const grantId of Array.from(grants.keys())) {
                const active = grants.get(grantId);
                if (active?.expiry !== undefined) yield* Fiber.interrupt(active.expiry);
              }
              grants.clear();
              control.stop();
              plane.stop();
              peakRss = Math.max(peakRss, readPeakRss(cgroupPath) ?? 0);
              fields.peak_rss_bytes = peakRss;
              fields.metrics = {
                exit_code: exitCode(),
                mount_count: mounts.size,
                cgroup_enabled: cgroup ? 1 : 0,
                guest_connected: guestExpected ? 1 : 0,
                egress_denied_count: plane.deniedCount(),
              };
              writeRecord({ ...running, status: "exited", exit_code: exitCode() });
              // QEMU is gone; stop virtiofsd and the socat bridges, then drop the overlay.
              yield* terminate(helpers);
              if (kvm !== undefined) yield* removeOverlay(kvm);
              rmSync(paths.root, { recursive: true, force: true });
            }),
          ),
        );
        const code = tier === "kvm" ? kvmExitCode(rawCode) : rawCode;
        if (stopRequested) {
          (fields as Record<string, unknown>)["outcome"] = "killed";
          return { id, run_id: run, code: exitCode() };
        }
        if (code !== 0) return yield* new SandboxExit({ code });
        return { id, run_id: run, code };
      }),
    options.eventsPath === undefined ? {} : { path: options.eventsPath },
  );
};

const safeRead = (path: string) => {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return "";
  }
};

/** Serve newline-delimited JSON requests on a 0600 Unix socket in a 0700 directory. */
const errorReply = (error: unknown): Record<string, unknown> => ({
  ok: false,
  error:
    typeof error === "object" && error !== null && "_tag" in error ? String(error._tag) : "error",
  detail:
    typeof error === "object" && error !== null && "reason" in error
      ? `${String(error.reason)}${"detail" in error ? `:${String(error.detail)}` : ""}`
      : String(error),
});

export const serveControl = (
  path: string,
  handle: (request: { method?: unknown; params?: unknown }) => Effect.Effect<unknown, unknown>,
) => {
  rmSync(path, { force: true });
  type Data = { buffer: string };
  const server = Bun.listen<Data>({
    unix: path,
    socket: {
      open(socket) {
        socket.data = { buffer: "" };
      },
      data(socket, chunk) {
        socket.data.buffer += new TextDecoder().decode(chunk);
        for (
          let nl = socket.data.buffer.indexOf("\n");
          nl !== -1;
          nl = socket.data.buffer.indexOf("\n")
        ) {
          const line = socket.data.buffer.slice(0, nl);
          socket.data.buffer = socket.data.buffer.slice(nl + 1);
          let request: { method?: unknown; params?: unknown };
          try {
            request = JSON.parse(line) as typeof request;
          } catch {
            socket.write(`${JSON.stringify({ ok: false, error: "bad_json" })}\n`);
            continue;
          }
          // Every request gets one reply, even when the handler dies with a defect.
          void Effect.runPromise(
            handle(request).pipe(
              Effect.map((result): Record<string, unknown> => ({ ok: true, result })),
              Effect.catchCause((cause) => Effect.succeed(errorReply(Cause.squash(cause)))),
            ),
          )
            .catch((error: unknown) => errorReply(error))
            .then((reply) => {
              try {
                socket.write(`${JSON.stringify(reply)}\n`);
              } catch {
                // The client went away.
              }
            });
        }
      },
    },
  });
  // The parent directory is 0700; the socket itself is 0600.
  chmodSync(path, 0o600);
  return {
    stop: () => {
      server.stop(true);
      rmSync(path, { force: true });
    },
  };
};
