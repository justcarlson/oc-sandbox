#!/usr/bin/env bun
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { BunRuntime, BunServices } from "@effect/platform-bun";
import { Effect, Option, Schema } from "effect";
import { Argument, Command, Flag } from "effect/cli";

import { land } from "./airlock";
import { callSandbox, isLive, listRecords, readRecord, recordPath } from "./control";
import { KVM_DEVICE, QEMU_BINARY, VHOST_VSOCK_DEVICE, hostProbe } from "./runners/kvm";
import {
  isSlotName,
  SlotError,
  leasePath,
  readLease,
  slotServe,
  slotsDir,
  acquireLease,
  releaseLease,
  waitForUpstreamReady,
} from "./slot-proxy";
import { loadSpec } from "./spec";
import { SandboxExit, findGuestBinary, up } from "./supervisor";
import { eventsPath, withWideEvent, writeProm } from "./telemetry";
import {
  VERSION,
  exec,
  errorTag,
  isPidAlive,
  isRecord,
  nowIso,
  parseTtl,
  runId,
  runtimeHome,
  sandboxPaths,
  stateHome,
  which,
} from "./util";

// ---------------------------------------------------------------------------
// Output

class UpFailed extends Schema.TaggedError<UpFailed>()("UpFailed", {
  reason: Schema.Literals(["opencode_not_ready", "supervisor_exited", "boot_timeout"]),
  detail: Schema.String,
}) {}

class LandError extends Schema.TaggedError<LandError>()("LandError", {
  reason: Schema.Literal("no_airlock"),
  detail: Schema.String,
}) {}

class BuildError extends Schema.TaggedError<BuildError>()("BuildError", {
  reason: Schema.Literals(["source_missing", "compile_failed"]),
  detail: Schema.String,
}) {}

const describeError = (error: unknown) => {
  if (!isRecord(error)) return { error: String(error) };
  const reason = error["reason"];
  const detail = [error["detail"], error["message"]].find((v) => typeof v === "string");
  return {
    error: errorTag(error) ?? "Error",
    ...(typeof reason === "string" ? { reason } : {}),
    ...(typeof detail === "string" ? { detail } : {}),
  };
};

const print = (json: boolean, value: unknown) =>
  Effect.sync(() => {
    if (json) console.log(JSON.stringify({ ok: true, result: value }));
    else if (value === undefined) return;
    else if (typeof value === "string") console.log(value);
    else console.log(JSON.stringify(value, null, 2));
  });

/** Print the result, or the error (as JSON with `--json`), and set the exit code. */
const output = <A>(json: boolean, effect: Effect.Effect<A, unknown>) =>
  effect.pipe(
    Effect.flatMap((value) => print(json, value)),
    Effect.catch((error: unknown) =>
      Effect.sync(() => {
        const described = describeError(error);
        if (json) console.log(JSON.stringify({ ok: false, ...described }));
        else
          console.error(
            `oc-sandbox: ${described.error}${"reason" in described ? ` ${described.reason}` : ""}${"detail" in described ? `: ${described.detail}` : ""}`,
          );
        process.exitCode = 1;
      }),
    ),
  );

const json = Flag.Boolean("json").pipe(
  Flag.withDescription("Print one JSON object for agents"),
  Flag.withDefault(false),
);
const sandboxId = Argument.String("sandbox").pipe(Argument.withDescription("Sandbox id"));

/** Argv that runs this program again (works from source and from a compiled binary). */
const selfArgv = () =>
  Bun.main.includes("$bunfs") ? [process.execPath] : [process.execPath, Bun.main];

/** Set by `main` for `run`: everything after `--`. */
let passthrough: ReadonlyArray<string> = [];

// ---------------------------------------------------------------------------
// up / supervise / run

const specArg = Argument.String("spec").pipe(
  Argument.withDescription("Path to oc-sandbox.toml"),
  Argument.withDefault("oc-sandbox.toml"),
);
const idFlag = Flag.String("id").pipe(
  Flag.withDescription("Sandbox id (default: <name>-<random>)"),
  Flag.optional,
);
const slotFlag = Flag.String("slot").pipe(
  Flag.withDescription("Lease T3 slot opencode-sbx-<N>"),
  Flag.optional,
);
const threadFlag = Flag.String("thread").pipe(
  Flag.withDescription("T3 thread id (stored only as a hash)"),
  Flag.optional,
);

const supervise = (
  specPath: string,
  options: { id?: string | undefined; slot?: string | undefined; thread?: string | undefined },
) =>
  Effect.gen(function* () {
    const spec = yield* loadSpec(specPath);
    const slot = options.slot;
    return yield* up({
      spec,
      baseDir: dirname(resolve(specPath)),
      ...(options.id === undefined ? {} : { id: options.id }),
      ...(slot === undefined ? {} : { slot }),
      ...(options.thread === undefined ? {} : { threadId: options.thread }),
      onReady: (record, _plane, access) => {
        if (slot === undefined) return;
        void Effect.runPromise(
          acquireLease({
            slot,
            sandbox_id: record.id,
            pid: process.pid,
            control_socket: record.control_socket,
            host_socket: record.host_socket,
            t3_mcp: spec.t3_mcp,
            leased_at: nowIso(),
            sandbox_password: access.serverPassword,
          }),
        ).catch((error: unknown) =>
          console.error(`oc-sandbox: slot lease failed: ${JSON.stringify(describeError(error))}`),
        );
      },
    }).pipe(
      Effect.ensuring(
        slot === undefined
          ? Effect.void
          : Effect.suspend(() => {
              const lease = readLease(slot);
              return lease === undefined || lease.pid !== process.pid
                ? Effect.void
                : releaseLease(slot, lease.sandbox_id);
            }),
      ),
    );
  });

const upCommand = Command.make(
  "up",
  {
    spec: specArg,
    id: idFlag,
    slot: slotFlag,
    thread: threadFlag,
    foreground: Flag.Boolean("foreground").pipe(Flag.withDefault(false)),
    json,
  },
  (config) => {
    const opts = {
      id: Option.getOrUndefined(config.id),
      slot: Option.getOrUndefined(config.slot),
      thread: Option.getOrUndefined(config.thread),
    };
    if (opts.slot !== undefined && !isSlotName(opts.slot)) {
      return output(
        config.json,
        Effect.fail(new SlotError({ reason: "bad_slot", detail: opts.slot })),
      );
    }
    if (config.foreground) return output(config.json, supervise(config.spec, opts));
    return output(
      config.json,
      Effect.gen(function* () {
        const spec = yield* loadSpec(config.spec);
        const id = opts.id ?? `${spec.name}-${runId().slice(0, 8)}`;
        const logDir = join(stateHome(), "logs");
        mkdirSync(logDir, { recursive: true, mode: 0o700 });
        const args = [
          ...selfArgv(),
          "supervise",
          resolve(config.spec),
          "--id",
          id,
          ...(opts.slot === undefined ? [] : ["--slot", opts.slot]),
          ...(opts.thread === undefined ? [] : ["--thread", opts.thread]),
        ];
        const child = Bun.spawn(args, {
          stdio: [
            "ignore",
            Bun.file(join(logDir, `${id}.supervisor.log`)),
            Bun.file(join(logDir, `${id}.supervisor.log`)),
          ],
          detached: true,
          env: process.env,
        });
        child.unref();
        for (let i = 0; i < 1200; i++) {
          const record = yield* readRecord(id).pipe(Effect.option);
          if (Option.isSome(record) && record.value.status === "running") {
            if (opts.slot !== undefined) {
              const lease = readLease(opts.slot);
              if (lease?.sandbox_id !== id) {
                yield* Effect.sleep(50);
                continue;
              }
              const readyUp = yield* Effect.promise(() =>
                waitForUpstreamReady(lease.control_socket, lease.sandbox_password),
              );
              if (!readyUp) {
                return yield* new UpFailed({
                  reason: "opencode_not_ready",
                  detail: "opencode_not_ready",
                });
              }
            }
            return record.value;
          }
          if (child.exitCode !== null) {
            return yield* new UpFailed({
              reason: "supervisor_exited",
              detail: readTail(join(logDir, `${id}.supervisor.log`)),
            });
          }
          yield* Effect.sleep(50);
        }
        return yield* new UpFailed({ reason: "boot_timeout", detail: "boot_timeout" });
      }),
    );
  },
).pipe(Command.withDescription("Start a sandbox from a spec and return once it is running"));

const superviseCommand = Command.make(
  "supervise",
  { spec: specArg, id: idFlag, slot: slotFlag, thread: threadFlag },
  (config) =>
    output(
      false,
      supervise(config.spec, {
        id: Option.getOrUndefined(config.id),
        slot: Option.getOrUndefined(config.slot),
        thread: Option.getOrUndefined(config.thread),
      }).pipe(
        Effect.catchTag("SandboxExit", (exit: SandboxExit) =>
          Effect.sync(() => (process.exitCode = exit.code)),
        ),
      ),
    ),
).pipe(Command.unlisted);

const readTail = (path: string) => {
  try {
    return readFileSync(path, "utf8").slice(-2000).trim();
  } catch {
    return "";
  }
};

const runCommand = Command.make(
  "run",
  {
    spec: Flag.String("spec").pipe(Flag.withDefault("oc-sandbox.toml")),
    timeout: Flag.String("timeout").pipe(
      Flag.withDescription("Kill after this long (30s, 10m, 2h)"),
      Flag.optional,
    ),
    land: Flag.Boolean("land").pipe(
      Flag.withDescription("Land the work after the command exits"),
      Flag.withDefault(false),
    ),
    id: idFlag,
    json,
  },
  (config) =>
    Effect.gen(function* () {
      const spec = yield* loadSpec(config.spec);
      const timeoutText = Option.getOrUndefined(config.timeout);
      const timeoutMs = timeoutText === undefined ? undefined : parseTtl(timeoutText);
      const id = Option.getOrUndefined(config.id) ?? `${spec.name}-${runId().slice(0, 8)}`;
      const result = yield* up({
        spec,
        id,
        baseDir: dirname(resolve(config.spec)),
        attach: true,
        ...(passthrough.length === 0 ? {} : { command: passthrough }),
        ...(timeoutMs === undefined ? {} : { timeoutMs }),
      }).pipe(
        Effect.map((r) => ({ id: r.id, code: 0 })),
        Effect.catchTag("SandboxExit", (exit: SandboxExit) =>
          Effect.succeed({ id, code: exit.code }),
        ),
      );
      const landed = config.land ? { land: yield* landSandbox(result.id, false) } : {};
      process.exitCode = result.code;
      // The attached command already wrote its own output; only --json adds a summary.
      return config.json ? { ...result, ...landed } : undefined;
    }).pipe((effect) => output(config.json, effect)),
).pipe(
  Command.withDescription(
    "Run a command in a new sandbox, attached, then tear it down (args after --)",
  ),
);

// ---------------------------------------------------------------------------
// Grants

const controlCommand = <const N extends string>(name: N, method: string, description: string) =>
  Command.make(name, { sandbox: sandboxId, json }, (config) =>
    output(config.json, callSandbox(config.sandbox, method)),
  ).pipe(Command.withDescription(description));

const ttlFlag = Flag.String("ttl").pipe(
  Flag.withDescription("Revoke automatically after 30s, 10m, 2h, 1d"),
  Flag.optional,
);

const allowCommand = Command.make(
  "allow",
  {
    sandbox: sandboxId,
    kind: Argument.Literals("kind", [
      "mount",
      "port_in",
      "port_out",
      "tool_bin",
      "tool_mcp",
      "egress",
      "model",
      "env",
    ]),
    value: Argument.String("value"),
    mode: Flag.Literals("mode", ["ro", "rw"]).pipe(Flag.withDefault("ro" as const)),
    as: Flag.String("as").pipe(Flag.optional),
    ttl: ttlFlag,
    json,
  },
  (config) =>
    output(
      config.json,
      callSandbox(config.sandbox, "allow", {
        kind: config.kind,
        value: config.value,
        mode: config.mode,
        ...(Option.isSome(config.as) ? { as: config.as.value } : {}),
        ...(Option.isSome(config.ttl) ? { ttl: config.ttl.value } : {}),
      }),
    ),
).pipe(Command.withDescription("Grant a capability to a running sandbox, live"));

const revokeCommand = Command.make(
  "revoke",
  { sandbox: sandboxId, grant: Argument.String("grant_id"), json },
  (config) =>
    output(config.json, callSandbox(config.sandbox, "revoke", { grant_id: config.grant })),
).pipe(Command.withDescription("Revoke a grant, live"));

const mountCommand = Command.make(
  "mount",
  {
    sandbox: sandboxId,
    host: Argument.String("host_path"),
    as: Flag.String("as").pipe(Flag.withDescription("Name under /mnt/live"), Flag.optional),
    rw: Flag.Boolean("rw").pipe(Flag.withDefault(false)),
    ttl: ttlFlag,
    json,
  },
  (config) =>
    output(
      config.json,
      callSandbox(config.sandbox, "mount", {
        host: resolve(config.host),
        mode: config.rw ? "rw" : "ro",
        ...(Option.isSome(config.as) ? { as: config.as.value } : {}),
        ...(Option.isSome(config.ttl) ? { ttl: config.ttl.value } : {}),
      }),
    ),
).pipe(
  Command.withDescription(
    "Bind a host path into a running sandbox at /mnt/live/<name>, no restart",
  ),
);

const umountCommand = Command.make(
  "umount",
  { sandbox: sandboxId, name: Argument.String("name"), json },
  (config) => output(config.json, callSandbox(config.sandbox, "umount", { name: config.name })),
).pipe(Command.withDescription("Remove a live mount, no restart"));

// ---------------------------------------------------------------------------
// land / logs / down

const landSandbox = (id: string, allowTripwires: boolean) =>
  Effect.gen(function* () {
    const record = yield* readRecord(id);
    if (record.host_repo === undefined || record.base_commit === undefined) {
      return yield* new LandError({ reason: "no_airlock", detail: id });
    }
    const hostRepo = record.host_repo;
    const baseCommit = record.base_commit;
    return yield* withWideEvent(
      "sandbox.land",
      { run_id: record.run_id, land_result: "none", tripwire_count: 0 },
      (fields) =>
        land({ id, hostRepo, workspace: record.workspace_source, baseCommit, allowTripwires }).pipe(
          Effect.tap((result) =>
            Effect.sync(() => {
              fields.land_result = result.tripwires.length > 0 ? "tripwire" : "clean";
              fields.tripwire_count = result.tripwires.length;
            }),
          ),
          Effect.tapError((error) =>
            Effect.sync(() => {
              const detail = error.detail;
              if (error.reason === "tripwire") {
                fields.land_result = "tripwire";
                fields.tripwire_count = detail.split(",").length;
              } else if (/fsck|bad object|corrupt|missing/i.test(detail))
                fields.land_result = "fsck_fail";
            }),
          ),
        ),
    );
  });

const landCommand = Command.make(
  "land",
  {
    sandbox: sandboxId,
    allowTripwires: Flag.Boolean("allow-tripwires").pipe(
      Flag.withDescription("Keep refs even when a tripwire fires (review them first)"),
      Flag.withDefault(false),
    ),
    json,
  },
  (config) => output(config.json, landSandbox(config.sandbox, config.allowTripwires)),
).pipe(
  Command.withDescription(
    "Fetch sandbox work into refs/sandbox/<id>/* with hooks off, fsck on and tripwire checks",
  ),
);

const logsCommand = Command.make(
  "logs",
  { sandbox: sandboxId, events: Flag.Boolean("events").pipe(Flag.withDefault(false)), json },
  (config) =>
    output(
      config.json,
      Effect.gen(function* () {
        const record = yield* readRecord(config.sandbox);
        if (!config.events) return readTail(record.log);
        const text = existsSync(eventsPath()) ? readFileSync(eventsPath(), "utf8") : "";
        return text
          .split("\n")
          .filter((line) => line.includes(`"run_id":"${record.run_id}"`))
          .join("\n");
      }),
    ),
).pipe(Command.withDescription("Show the sandbox log, or its wide events with --events"));

const downCommand = controlCommand("down", "down", "Stop a running sandbox");
const grantsCommand = controlCommand("grants", "grants", "List live grants");
const statusCommand = controlCommand("status", "status", "Show sandbox status, policy and grants");

const listCommand = Command.make("list", { json }, (config) =>
  output(
    config.json,
    Effect.sync(() =>
      listRecords().map((r) => ({
        id: r.id,
        status: isLive(r) ? r.status : "exited",
        runner: r.runner,
        slot: r.slot ?? "",
      })),
    ),
  ),
).pipe(Command.withDescription("List sandboxes"));

// ---------------------------------------------------------------------------
// gc / doctor / build-guest

const sizeOf = (path: string): number => {
  try {
    const stat = lstatSync(path);
    if (!stat.isDirectory()) return stat.size;
    return readdirSync(path).reduce((sum, name) => sum + sizeOf(join(path, name)), stat.size);
  } catch {
    return 0;
  }
};

const removeTracked = (path: string, totals: { removed: number; freed: number }) => {
  if (!existsSync(path)) return;
  totals.freed += sizeOf(path);
  rmSync(path, { recursive: true, force: true });
  totals.removed += 1;
};

const gc = (all: boolean) =>
  withWideEvent("sandbox.gc", { removed_count: 0, freed_bytes: 0 }, (fields) =>
    Effect.gen(function* () {
      const totals = { removed: 0, freed: 0 };
      const live = new Set<string>();
      for (const record of listRecords()) {
        if (isLive(record)) {
          live.add(record.id);
          continue;
        }
        removeTracked(record.runtime_dir, totals);
        if (all || !record.airlock) {
          if (record.airlock) removeTracked(sandboxPaths(record.id).workspace, totals);
          removeTracked(record.log, totals);
          removeTracked(recordPath(record.id), totals);
        }
      }
      // Runtime dirs with no live record.
      if (existsSync(runtimeHome())) {
        for (const name of readdirSync(runtimeHome()))
          if (!live.has(name)) removeTracked(join(runtimeHome(), name), totals);
      }
      // Stale slot leases.
      if (existsSync(slotsDir())) {
        for (const name of readdirSync(slotsDir())) {
          const slot = name.replace(/\.json$/, "");
          const lease = readLease(slot);
          if (lease === undefined || !isPidAlive(lease.pid)) removeTracked(leasePath(slot), totals);
        }
      }
      fields.removed_count = totals.removed;
      fields.freed_bytes = totals.freed;
      yield* writeProm("gc", {
        success: true,
        gauges: {
          gc_removed_count: totals.removed,
          gc_freed_bytes: totals.freed,
          sandboxes_running: live.size,
        },
      });
      return { removed_count: totals.removed, freed_bytes: totals.freed, running: [...live] };
    }).pipe(Effect.tapError(() => writeProm("gc", { success: false, gauges: {} }))),
  );

const gcCommand = Command.make(
  "gc",
  {
    all: Flag.Boolean("all").pipe(
      Flag.withDescription("Also delete unlanded airlock workspaces"),
      Flag.withDefault(false),
    ),
    json,
  },
  (config) => output(config.json, gc(config.all)),
).pipe(Command.withDescription("Remove state left by sandboxes that are gone"));

export type DoctorCheck = {
  readonly name: string;
  readonly ok: boolean;
  readonly required: boolean;
  readonly detail: string;
};

const kvmProbeDevice = hostProbe.usable;

export const doctor = Effect.gen(function* () {
  const checks: Array<DoctorCheck> = [];
  const add = (name: string, ok: boolean, required: boolean, detail: string) =>
    checks.push({ name, ok, required, detail });
  for (const [name, required] of [
    ["bwrap", true],
    ["unshare", true],
    ["nsenter", true],
    ["git", true],
    ["podman", false],
    ["systemd-run", false],
  ] as const) {
    const path = which(name);
    add(name, path !== undefined, required, path ?? "not found");
  }
  const userns = yield* exec(["unshare", "-Ur", "true"]);
  add(
    "userns",
    userns.code === 0,
    true,
    userns.code === 0 ? "unprivileged user namespaces work" : userns.stderr.trim(),
  );
  const bwrap = yield* exec([
    "bwrap",
    "--unshare-all",
    "--ro-bind",
    "/usr",
    "/usr",
    "--symlink",
    "usr/lib",
    "/lib",
    "--symlink",
    "usr/lib64",
    "/lib64",
    "--symlink",
    "usr/bin",
    "/bin",
    "--",
    "/usr/bin/true",
  ]);
  add("bwrap_sandbox", bwrap.code === 0, true, bwrap.code === 0 ? "ok" : bwrap.stderr.trim());
  add("cgroup_v2", existsSync("/sys/fs/cgroup/cgroup.controllers"), false, "/sys/fs/cgroup");
  const scope = yield* exec([
    "systemd-run",
    "--user",
    "--scope",
    "--quiet",
    "--collect",
    "--",
    "true",
  ]);
  add("user_scope", scope.code === 0, false, scope.code === 0 ? "limits apply" : "limits off");
  // Optional: only `tier = "kvm"` needs these.
  const kvmDevice = kvmProbeDevice(KVM_DEVICE);
  add("kvm", kvmDevice, false, kvmDevice ? KVM_DEVICE : `${KVM_DEVICE} not readable and writable`);
  const vsock = kvmProbeDevice(VHOST_VSOCK_DEVICE);
  add(
    "vhost_vsock",
    vsock,
    false,
    vsock ? VHOST_VSOCK_DEVICE : `${VHOST_VSOCK_DEVICE} not readable and writable`,
  );
  const qemu = which(QEMU_BINARY);
  add("qemu", qemu !== undefined, false, qemu ?? "not found");
  for (const name of ["qemu-img", "virtiofsd", "socat"]) {
    const path = which(name);
    add(
      name,
      path !== undefined,
      false,
      path ?? (name === "virtiofsd" ? "not found (9p fallback)" : "not found"),
    );
  }
  const opencode = existsSync("/usr/lib/opencode/opencode")
    ? "/usr/lib/opencode/opencode"
    : which("opencode");
  add("opencode", opencode !== undefined, false, opencode ?? "not found");
  const guest = findGuestBinary();
  add("guest_binary", guest !== undefined, false, guest ?? "run: oc-sandbox build-guest");
  const ok = checks.every((check) => check.ok || !check.required);
  yield* writeProm("doctor", {
    success: ok,
    gauges: Object.fromEntries(
      checks.map((check) => [`doctor_${check.name.replaceAll("-", "_")}_ok`, check.ok ? 1 : 0]),
    ),
  });
  return { ok, checks };
});

const checkLabel = (c: { ok: boolean; required: boolean }) => {
  if (c.ok) return "ok  ";
  return c.required ? "FAIL" : "warn";
};

const doctorCommand = Command.make("doctor", { json }, (config) =>
  output(
    config.json,
    doctor.pipe(
      Effect.tap((result) =>
        Effect.sync(() => {
          if (!result.ok) process.exitCode = 1;
        }),
      ),
      Effect.map((result) =>
        config.json
          ? result
          : result.checks.map((c) => `${checkLabel(c)} ${c.name}: ${c.detail}`).join("\n"),
      ),
    ),
  ),
).pipe(Command.withDescription("Check host support for every runner"));

const buildGuestCommand = Command.make(
  "build-guest",
  {
    out: Flag.String("out").pipe(Flag.withDefault(join(stateHome(), "bin", "oc-sandbox-guest"))),
    json,
  },
  (config) =>
    output(
      config.json,
      Effect.gen(function* () {
        const source = join(dirname(fileURLToPath(import.meta.url)), "guest-shim.ts");
        if (!existsSync(source))
          return yield* new BuildError({
            reason: "source_missing",
            detail: "guest source not found; build from a checkout",
          });
        mkdirSync(dirname(config.out), { recursive: true, mode: 0o755 });
        const bun = which("bun") ?? process.execPath;
        const result = yield* exec([
          bun,
          "build",
          "--compile",
          "--target=bun-linux-x64",
          source,
          "--outfile",
          config.out,
        ]);
        if (result.code !== 0)
          return yield* new BuildError({ reason: "compile_failed", detail: result.stderr.trim() });
        return { path: config.out, bytes: statSync(config.out).size };
      }),
    ),
).pipe(Command.withDescription("Compile the in-sandbox relay (oc-sandbox-guest)"));

const slotServeCommand = Command.make(
  "slot-serve",
  { slot: Argument.String("slot") },
  () => Effect.void,
).pipe(
  Command.withDescription(
    "Act as the OpenCode binary for T3 slot opencode-sbx-<N>: slot-serve <slot> serve --hostname=127.0.0.1 --port=<p>",
  ),
);

export const root = Command.make("oc-sandbox").pipe(
  Command.withDescription("Live-grant sandboxes for OpenCode agents"),
  Command.withSubcommands([
    upCommand,
    superviseCommand,
    runCommand,
    allowCommand,
    revokeCommand,
    grantsCommand,
    mountCommand,
    umountCommand,
    landCommand,
    logsCommand,
    downCommand,
    statusCommand,
    listCommand,
    gcCommand,
    doctorCommand,
    slotServeCommand,
    buildGuestCommand,
  ]),
);

const main = () => {
  const argv = process.argv.slice(2);
  if (argv[0] === "slot-serve" && argv.length > 2) {
    // T3 passes OpenCode's own flags, so they bypass the CLI parser.
    Effect.runPromise(slotServe(argv[1] ?? "", argv.slice(2))).then(
      (code) => process.exit(code),
      (error: unknown) => {
        // Never print details: startup output can hold credentials.
        console.error(`oc-sandbox slot-serve failed: ${describeError(error).error}`);
        process.exit(1);
      },
    );
    return;
  }
  let args = argv;
  if (argv[0] === "run") {
    const dash = argv.indexOf("--");
    if (dash !== -1) {
      passthrough = argv.slice(dash + 1);
      args = argv.slice(0, dash);
    }
  }
  Command.runWith(root, { version: VERSION })(args).pipe(
    Effect.provide(BunServices.layer),
    BunRuntime.runMain,
  );
};

if (import.meta.main) main();
