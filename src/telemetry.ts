import { appendFileSync, chmodSync, mkdirSync, renameSync, writeFileSync } from "node:fs";
import { hostname } from "node:os";
import { join } from "node:path";

import { Effect, Exit, Option, Schema } from "effect";

import { WideEvent, type WideEventName, wideEventKeys } from "./spec";
import { VERSION, nowIso, runId, sha256, stateHome } from "./util";

/** Raised when a row fails the host self-check. The row is never printed. */
export class TelemetryRejected extends Schema.TaggedError<TelemetryRejected>()(
  "TelemetryRejected",
  {
    reason: Schema.Literals(["key_set", "banned_key", "secret_value", "schema", "pattern"]),
    key: Schema.String,
  },
) {}

const TOKEN = /^[A-Za-z0-9_.:-]{0,80}$/;

/** Key names that the journald redact rules treat as secrets (logs standard, section 2). */
const BANNED_KEY =
  /(pass|passwd|password|passphrase|pwd|secret|token|api_key|api-key|apikey)(key|_key|\.key|-key|_access_key)?$|(cookie|authorization)$/i;

/** Secret-shaped values (logs standard, section 3). */
const SECRET_VALUE: ReadonlyArray<RegExp> = [
  /(pass|passwd|password|passphrase|pwd|secret|token|key|cookie|authorization)["'\s]*[:=]/i,
  /COMMAND=/,
  /\bsk-[A-Za-z0-9_-]{16,}/,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/,
  /\bgithub_pat_[A-Za-z0-9_]{20,}/,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\./,
  /\bBearer\s+\S{8,}/i,
  /\btskey-[A-Za-z0-9-]{10,}/,
];

export const isBannedKey = (key: string) => BANNED_KEY.test(key);
export const isSecretValue = (value: string) => SECRET_VALUE.some((pattern) => pattern.test(value));

/** Map a value that fails its pattern to `other`, as the fleet `keep()` helper does. */
export const keep = (value: string) =>
  TOKEN.test(value) && !isSecretValue(value) ? value : "other";

type Row = Record<string, unknown>;

/** 64-hex SHA-256 of a value that must not leave the host; 64 zeros for "no value". */
export const hash64 = (value: string) => (value === "" ? "0".repeat(64) : sha256(value));

/** `os.hostname()` clamped to a slug. */
export const hostSlug = (name: string = hostname()) => {
  const slug = name
    .toLowerCase()
    .split(".")[0]
    ?.replace(/[^a-z0-9-]/g, "-")
    .replace(/^-+/, "")
    .slice(0, 63);
  return slug === undefined || slug === "" ? "unknown" : slug;
};

const checkValue = (key: string, value: unknown): TelemetryRejected | undefined => {
  if (isBannedKey(key)) return new TelemetryRejected({ reason: "banned_key", key });
  if (typeof value === "string") {
    if (isSecretValue(value)) return new TelemetryRejected({ reason: "secret_value", key });
    if (!TOKEN.test(value)) return new TelemetryRejected({ reason: "pattern", key });
  }
  if (typeof value === "object" && value !== null) {
    for (const [inner, innerValue] of Object.entries(value)) {
      const failure = checkValue(inner, innerValue);
      if (failure !== undefined) return failure;
    }
  }
  return undefined;
};

/** Check a row on the host before it is written: exact key set, names, values, then schema. */
export const selfCheck = (row: Row) =>
  Effect.gen(function* () {
    const name = row["event"];
    const expected =
      typeof name === "string" && Object.hasOwn(wideEventKeys, name)
        ? wideEventKeys[name as WideEventName]
        : undefined;
    const keys = Object.keys(row).toSorted();
    if (expected === undefined || keys.join(",") !== expected.join(",")) {
      const extra =
        keys.find((key) => !(expected ?? []).includes(key)) ??
        (expected ?? []).find((key) => !keys.includes(key)) ??
        "event";
      return yield* new TelemetryRejected({ reason: "key_set", key: extra });
    }
    for (const key of keys) {
      const failure = checkValue(key, row[key]);
      if (failure !== undefined) return yield* failure;
    }
    return yield* Schema.decodeUnknownEffect(WideEvent)(row).pipe(
      Effect.mapError(() => new TelemetryRejected({ reason: "schema", key: "row" })),
    );
  });

const sortKeys = (value: unknown): unknown => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return value;
  const sorted: Row = {};
  for (const key of Object.keys(value).toSorted()) sorted[key] = sortKeys((value as Row)[key]);
  return sorted;
};

/** Compact JSON with sorted keys. This is what `events.jsonl` holds. */
export const formatLine = (row: Row) => JSON.stringify(sortKeys(row));

/** The journald form: `<3>` (priority err) when the work failed. */
export const journalLine = (row: Row) => {
  const failed = row["outcome"] !== "success" && row["outcome"] !== "denied";
  return failed ? `<3>${formatLine(row)}` : formatLine(row);
};

export const eventsPath = () => join(stateHome(), "telemetry", "events.jsonl");

/** Self-check, then append one line to the events file (mode 0600). */
export const emit = (row: Row, path: string = eventsPath()) =>
  selfCheck(row).pipe(
    Effect.flatMap((checked) =>
      Effect.sync(() => {
        const line = formatLine(checked);
        mkdirSync(join(path, ".."), { recursive: true, mode: 0o700 });
        appendFileSync(path, `${line}\n`, { mode: 0o600 });
        chmodSync(path, 0o600);
        if (process.env["OC_SANDBOX_EVENTS_STDOUT"] === "1")
          process.stdout.write(`${journalLine(checked)}\n`);
        return line;
      }),
    ),
  );

type Envelope =
  | "event"
  | "event_version"
  | "host"
  | "started_at"
  | "duration_ms"
  | "outcome"
  | "error_type"
  | "release";
type Fields<N extends WideEventName> = {
  -readonly [K in keyof Omit<Extract<WideEvent, { event: N }>, Envelope | "run_id">]: Extract<
    WideEvent,
    { event: N }
  >[K];
} & { run_id?: string };

const isTimeout = (cause: unknown) =>
  typeof cause === "object" &&
  cause !== null &&
  "_tag" in cause &&
  /Timeout/.test(String(cause._tag));

const errorType = (cause: unknown): string => {
  const tagged =
    typeof cause === "object" && cause !== null && "_tag" in cause ? String(cause._tag) : undefined;
  return keep(tagged ?? (cause instanceof Error ? cause.name : "unknown"));
};

/**
 * Run `body` and emit one wide event when it ends, success or failure (Effect `onExit`).
 * The body may fill in fields through the mutable bag it receives.
 */
export const withWideEvent = <N extends WideEventName, A, E, R>(
  event: N,
  initial: Fields<N>,
  body: (fields: Fields<N>) => Effect.Effect<A, E, R>,
  options: { readonly path?: string; readonly onEmit?: (line: string) => void } = {},
): Effect.Effect<A, E, R> => {
  const fields: Fields<N> = { ...initial };
  const started = Date.now();
  const startedAt = nowIso();
  return Effect.suspend(() => body(fields)).pipe(
    Effect.onExit((exit) => {
      const failure = Exit.isFailure(exit) ? Exit.findErrorOption(exit) : Option.none();
      const interrupted = Exit.isFailure(exit) && Exit.hasInterrupts(exit);
      const bag = fields as Row;
      const denied = bag["outcome"] === "denied";
      // A body that ended its own child on request (e.g. `down`) reports "killed".
      const killed = bag["outcome"] === "killed";
      const row: Row = {
        ...bag,
        event,
        event_version: 1,
        run_id: fields.run_id ?? runId(),
        host: hostSlug(),
        started_at: startedAt,
        duration_ms: Math.max(0, Date.now() - started),
        outcome: killed
          ? "killed"
          : Exit.isSuccess(exit)
            ? denied
              ? "denied"
              : "success"
            : interrupted
              ? "killed"
              : isTimeout(Option.getOrUndefined(failure))
                ? "timeout"
                : "error",
        error_type: Exit.isSuccess(exit)
          ? keep(typeof bag["error_type"] === "string" ? bag["error_type"] : "")
          : interrupted
            ? "interrupted"
            : errorType(Option.getOrUndefined(failure)),
        release: VERSION,
      };
      return emit(row, options.path).pipe(
        Effect.tap((line) => Effect.sync(() => options.onEmit?.(line))),
        Effect.ignore,
      );
    }),
  );
};

// ---------------------------------------------------------------------------
// Prometheus textfile (logs standard, section 5)

export type Probe = {
  readonly success: boolean;
  /** Measured gauges, without the `sc_oc_sandbox_` prefix. Dropped when `success` is false. */
  readonly gauges: Readonly<Record<string, number>>;
  readonly timestampSeconds?: number;
};

export const textfileDir = () =>
  process.env["OC_SANDBOX_TEXTFILE_DIR"] ?? join(stateHome(), "metrics");

const METRIC = /^[a-z_][a-z0-9_]*$/;

export const renderProm = (probe: string, result: Probe) => {
  const prefix = `sc_oc_sandbox_${probe}`;
  const lines: Array<string> = [];
  const add = (name: string, value: number, help: string) => {
    if (!METRIC.test(name)) return;
    lines.push(`# HELP ${name} ${help}`, `# TYPE ${name} gauge`, `${name} ${value}`);
  };
  add(`${prefix}_success`, result.success ? 1 : 0, `1 when the last ${probe} run succeeded.`);
  add(
    // One name per file: node_exporter rejects a metric name repeated across textfiles.
    `${prefix}_timestamp_seconds`,
    result.timestampSeconds ?? Math.floor(Date.now() / 1000),
    `Time of the last ${probe} run.`,
  );
  if (result.success) {
    for (const [name, value] of Object.entries(result.gauges).toSorted(([a], [b]) =>
      a.localeCompare(b),
    )) {
      add(`sc_oc_sandbox_${name}`, value, `oc-sandbox ${name.replaceAll("_", " ")}.`);
    }
  }
  return `${lines.join("\n")}\n`;
};

/** Write `sc_oc_sandbox_<probe>.prom` through a temp file and `rename`, so scrapes never see half a file. */
export const writeProm = (probe: string, result: Probe, dir: string = textfileDir()) =>
  Effect.sync(() => {
    mkdirSync(dir, { recursive: true, mode: 0o755 });
    const target = join(dir, `sc_oc_sandbox_${probe}.prom`);
    const temp = `${target}.${process.pid}.${Date.now()}.tmp`;
    writeFileSync(temp, renderProm(probe, result), { mode: 0o644 });
    renameSync(temp, target);
    return target;
  });
