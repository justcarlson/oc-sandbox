import { Effect, Schema } from "effect";

/** Errors raised while loading or validating a sandbox spec. */
export class SpecError extends Schema.TaggedError<SpecError>()("SpecError", {
  reason: Schema.Literals(["read_failed", "toml_invalid", "schema_invalid"]),
  detail: Schema.String,
}) {}

const Id = Schema.String.pipe(Schema.check(Schema.isPattern(/^[a-z0-9][a-z0-9-]{0,62}$/)));
const MountName = Schema.String.pipe(
  Schema.check(Schema.isPattern(/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/)),
);
const PortNumber = Schema.Number.pipe(
  Schema.check(Schema.isInt(), Schema.isBetween({ minimum: 1, maximum: 65535 })),
);
const Mode = Schema.Literals(["ro", "rw"]);

export const MountSpec = Schema.Struct({
  host: Schema.String,
  as: MountName,
  mode: Mode.pipe(Schema.withDecodingDefaultKey(Effect.succeed("ro" as const))),
});
export type MountSpec = typeof MountSpec.Type;

export const ImageSpec = Schema.Struct({
  base: Schema.String.pipe(
    Schema.withDecodingDefaultKey(Effect.succeed("docker.io/library/debian:bookworm-slim")),
  ),
  packages: Schema.Array(Schema.String).pipe(Schema.withDecodingDefaultKey(Effect.succeed([]))),
  run: Schema.Array(Schema.String).pipe(Schema.withDecodingDefaultKey(Effect.succeed([]))),
});
export type ImageSpec = typeof ImageSpec.Type;

export const LimitsSpec = Schema.Struct({
  memory: Schema.optionalKey(Schema.String.pipe(Schema.check(Schema.isPattern(/^\d+[KMGT]?$/)))),
  cpu_percent: Schema.optionalKey(
    Schema.Number.pipe(
      Schema.check(Schema.isInt(), Schema.isBetween({ minimum: 1, maximum: 6400 })),
    ),
  ),
  tasks: Schema.optionalKey(
    Schema.Number.pipe(
      Schema.check(Schema.isInt(), Schema.isBetween({ minimum: 1, maximum: 1_000_000 })),
    ),
  ),
});

/** `tier = "kvm"`: a QEMU/KVM microVM booted from a disposable overlay of a base disk image. */
export const KvmSpec = Schema.Struct({
  /** Base qcow2 or raw disk image. It is never written: each sandbox gets a copy-on-write overlay. */
  image: Schema.optionalKey(Schema.String),
  vcpus: Schema.Number.pipe(
    Schema.check(Schema.isInt(), Schema.isBetween({ minimum: 1, maximum: 256 })),
    Schema.withDecodingDefaultKey(Effect.succeed(2)),
  ),
  memory_mb: Schema.Number.pipe(
    Schema.check(Schema.isInt(), Schema.isBetween({ minimum: 128, maximum: 1_048_576 })),
    Schema.withDecodingDefaultKey(Effect.succeed(4096)),
  ),
  /** Direct-boot kernel. Without it QEMU boots the image through firmware. */
  kernel: Schema.optionalKey(Schema.String),
  initrd: Schema.optionalKey(Schema.String),
  /** `virtiofsd` binary. Default: the one on `PATH`; without one, QEMU's built-in 9p is used. */
  virtiofsd: Schema.optionalKey(Schema.String),
});
export type KvmSpec = typeof KvmSpec.Type;

export const Tier = Schema.Literals(["bwrap", "podman", "kvm"]);
export type Tier = typeof Tier.Type;

export const LlmSpec = Schema.Struct({
  upstream: Schema.String,
  fallback: Schema.optionalKey(Schema.String),
  key_file: Schema.optionalKey(Schema.String),
  key_header: Schema.Literals(["authorization", "x-api-key"]).pipe(
    Schema.withDecodingDefaultKey(Effect.succeed("authorization" as const)),
  ),
  models: Schema.Array(Schema.String).pipe(Schema.withDecodingDefaultKey(Effect.succeed([]))),
  paths: Schema.Array(Schema.String).pipe(
    Schema.withDecodingDefaultKey(
      Effect.succeed(["/v1/chat/completions", "/v1/messages", "/v1/models", "/v1/responses"]),
    ),
  ),
});
export type LlmSpec = typeof LlmSpec.Type;

export const McpSpec = Schema.Struct({
  upstream: Schema.optionalKey(Schema.String),
  tools: Schema.Array(Schema.String).pipe(Schema.withDecodingDefaultKey(Effect.succeed([]))),
});

/** The declarative `oc-sandbox.toml` file. */
export const SandboxSpec = Schema.Struct({
  name: Id,
  workspace: Schema.String.pipe(Schema.withDecodingDefaultKey(Effect.succeed("."))),
  command: Schema.Array(Schema.String).pipe(
    Schema.withDecodingDefaultKey(
      Effect.succeed(["opencode", "serve", "--hostname=127.0.0.1", "--port=4096"]),
    ),
  ),
  opencode: Schema.String.pipe(
    Schema.withDecodingDefaultKey(Effect.succeed("/usr/lib/opencode/opencode")),
  ),
  t3_mcp: Schema.Literals(["none", "allowlist"]).pipe(
    Schema.withDecodingDefaultKey(Effect.succeed("none" as const)),
  ),
  gui: Schema.Boolean.pipe(Schema.withDecodingDefaultKey(Effect.succeed(false))),
  airlock: Schema.Boolean.pipe(Schema.withDecodingDefaultKey(Effect.succeed(true))),
  tier: Schema.optionalKey(Tier),
  image: Schema.optionalKey(ImageSpec),
  kvm: Schema.optionalKey(KvmSpec),
  limits: Schema.optionalKey(LimitsSpec),
  llm: Schema.optionalKey(LlmSpec),
  mcp: Schema.optionalKey(McpSpec),
  egress: Schema.Struct({
    domains: Schema.Array(Schema.String).pipe(Schema.withDecodingDefaultKey(Effect.succeed([]))),
  }).pipe(Schema.withDecodingDefaultKey(Effect.succeed({ domains: [] }))),
  ports: Schema.Struct({
    inbound: Schema.Array(PortNumber).pipe(Schema.withDecodingDefaultKey(Effect.succeed([]))),
    outbound: Schema.Array(PortNumber).pipe(Schema.withDecodingDefaultKey(Effect.succeed([]))),
  }).pipe(Schema.withDecodingDefaultKey(Effect.succeed({ inbound: [], outbound: [] }))),
  mount: Schema.Array(MountSpec).pipe(Schema.withDecodingDefaultKey(Effect.succeed([]))),
  env: Schema.Record(Schema.String, Schema.String).pipe(
    Schema.withDecodingDefaultKey(Effect.succeed({})),
  ),
});
export type SandboxSpec = typeof SandboxSpec.Type;

/**
 * The runner a spec selects: an explicit `tier` wins. Otherwise Podman when the spec needs an
 * image or a GUI, else bwrap. KVM is never chosen automatically.
 */
export const runnerFor = (spec: SandboxSpec): Tier =>
  spec.tier ?? (spec.image !== undefined || spec.gui ? "podman" : "bwrap");

export const GrantKind = Schema.Literals([
  "mount",
  "port_in",
  "port_out",
  "tool_bin",
  "tool_mcp",
  "egress",
  "model",
  "env",
]);
export type GrantKind = typeof GrantKind.Type;

/** One live capability grant on a running sandbox. */
export const GrantRecord = Schema.Struct({
  id: Schema.String,
  kind: GrantKind,
  value: Schema.String,
  as: Schema.optionalKey(Schema.String),
  mode: Schema.optionalKey(Mode),
  granted_at: Schema.String,
  expires_at: Schema.optionalKey(Schema.String),
});
export type GrantRecord = typeof GrantRecord.Type;

/** The live policy that the socket plane enforces. */
export const CapabilityPolicy = Schema.Struct({
  models: Schema.Array(Schema.String),
  llm_paths: Schema.Array(Schema.String),
  egress_domains: Schema.Array(Schema.String),
  mcp_tools: Schema.Array(Schema.String),
  ports_in: Schema.Array(PortNumber),
  ports_out: Schema.Array(PortNumber),
});
export type CapabilityPolicy = typeof CapabilityPolicy.Type;

/** An atomic lease that binds a T3 OpenCode slot (`opencode-sbx-<N>`) to a sandbox. */
export const SlotLease = Schema.Struct({
  slot: Schema.String.pipe(Schema.check(Schema.isPattern(/^opencode-sbx-\d{1,3}$/))),
  sandbox_id: Id,
  pid: Schema.Number,
  control_socket: Schema.String,
  host_socket: Schema.String,
  t3_mcp: Schema.Literals(["none", "allowlist"]),
  leased_at: Schema.String,
  /**
   * The sandbox's own OpenCode server password, which the proxy sends upstream. It is not T3's
   * password. The lease file is `0600`; never print or log a lease.
   */
  sandbox_password: Schema.optionalKey(Schema.String),
});
export type SlotLease = typeof SlotLease.Type;

const Token = Schema.String.pipe(Schema.check(Schema.isPattern(/^[A-Za-z0-9_.:-]{0,80}$/)));
const RunIdField = Schema.String.pipe(Schema.check(Schema.isPattern(/^[0-9a-f]{32}$/)));
/** `FixedString(64)` in ClickHouse: a full SHA-256, or 64 zeros for "no value". */
const Hash64 = Schema.String.pipe(Schema.check(Schema.isPattern(/^[0-9a-f]{64}$/)));
const Count = Schema.Number.pipe(Schema.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(0)));
const StartedAt = Schema.String.pipe(
  Schema.check(Schema.isPattern(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/)),
);
const HostSlug = Schema.String.pipe(Schema.check(Schema.isPattern(/^[a-z0-9][a-z0-9-]{0,62}$/)));
const Outcome = Schema.Literals(["success", "error", "timeout", "killed"]);
export const LandResultValue = Schema.Literals(["none", "clean", "tripwire", "fsck_fail"]);
export type LandResultValue = typeof LandResultValue.Type;
const MetricKey = Schema.String.pipe(Schema.check(Schema.isPattern(/^[a-z][a-z0-9_.]{0,63}$/)));
const Finite = Schema.Number.pipe(Schema.check(Schema.isFinite()));

/**
 * Wide events. Key sets match `agent.sandbox_runs` / `agent.sandbox_grants`
 * (the downstream telemetry schema) plus the section 2 envelope.
 */
export const SandboxRunEvent = Schema.Struct({
  event: Schema.Literal("sandbox.run"),
  event_version: Schema.Literal(1),
  run_id: RunIdField,
  parent_run_id: Schema.String.pipe(Schema.check(Schema.isPattern(/^(|[0-9a-f]{32})$/))),
  host: HostSlug,
  slot: Token,
  thread_hash: Hash64,
  tier: Tier,
  spec_sha256: Hash64,
  started_at: StartedAt,
  duration_ms: Count,
  boot_ms: Count,
  outcome: Outcome,
  error_type: Token,
  release: Token,
  peak_rss_bytes: Count,
  grants_allowed_count: Count,
  grants_denied_count: Count,
  land_result: LandResultValue,
  tripwire_count: Count,
  metrics: Schema.Record(MetricKey, Finite),
});
export const SandboxGrantEvent = Schema.Struct({
  event: Schema.Literal("sandbox.grant"),
  event_version: Schema.Literal(1),
  grant_id: Token,
  run_id: RunIdField,
  host: HostSlug,
  started_at: StartedAt,
  duration_ms: Count,
  grant_kind: GrantKind,
  action: Schema.Literals(["allow", "revoke", "deny", "expire"]),
  mode: Schema.Literals(["ro", "rw", "allowlist", "in", "out", "other"]),
  target_hash: Hash64,
  sensitive_override: Schema.Literals([0, 1]),
  ttl_seconds: Count,
  outcome: Schema.Literals(["success", "error", "denied"]),
  error_type: Token,
  release: Token,
});
export const SandboxLandEvent = Schema.Struct({
  event: Schema.Literal("sandbox.land"),
  event_version: Schema.Literal(1),
  run_id: RunIdField,
  host: HostSlug,
  started_at: StartedAt,
  duration_ms: Count,
  outcome: Outcome,
  error_type: Token,
  land_result: LandResultValue,
  tripwire_count: Count,
  release: Token,
});
export const SandboxGcEvent = Schema.Struct({
  event: Schema.Literal("sandbox.gc"),
  event_version: Schema.Literal(1),
  run_id: RunIdField,
  host: HostSlug,
  started_at: StartedAt,
  duration_ms: Count,
  outcome: Outcome,
  error_type: Token,
  removed_count: Count,
  freed_bytes: Count,
  release: Token,
});
export const WideEvent = Schema.Union([
  SandboxRunEvent,
  SandboxGrantEvent,
  SandboxLandEvent,
  SandboxGcEvent,
]);
export type WideEvent = typeof WideEvent.Type;
export type WideEventName = WideEvent["event"];

/** Exact key sets, used by the telemetry self-check. */
export const wideEventKeys: Readonly<Record<WideEventName, ReadonlyArray<string>>> = {
  "sandbox.run": Object.keys(SandboxRunEvent.fields).toSorted(),
  "sandbox.grant": Object.keys(SandboxGrantEvent.fields).toSorted(),
  "sandbox.land": Object.keys(SandboxLandEvent.fields).toSorted(),
  "sandbox.gc": Object.keys(SandboxGcEvent.fields).toSorted(),
};

export const decodeSpec = (input: unknown) =>
  Schema.decodeUnknownEffect(SandboxSpec)(input).pipe(
    Effect.mapError((error) => new SpecError({ reason: "schema_invalid", detail: String(error) })),
  );

/** Parse TOML text with `Bun.TOML.parse` and validate it. */
export const parseSpec = (text: string) =>
  Effect.try({
    try: () => Bun.TOML.parse(text),
    catch: (error) => new SpecError({ reason: "toml_invalid", detail: String(error) }),
  }).pipe(Effect.flatMap(decodeSpec));

export const loadSpec = (path: string) =>
  Effect.tryPromise({
    try: () => Bun.file(path).text(),
    catch: (error) => new SpecError({ reason: "read_failed", detail: String(error) }),
  }).pipe(Effect.flatMap(parseSpec));
