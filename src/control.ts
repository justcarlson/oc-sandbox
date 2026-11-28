import {
  existsSync,
  readdirSync,
  readFileSync,
  renameSync,
  writeFileSync,
  mkdirSync,
} from "node:fs";
import { join } from "node:path";

import { Effect, Schema } from "effect";

import { isPidAlive, stateHome } from "./util";

/** The record a running supervisor keeps on disk for the CLI, `land` and `gc`. */
export type SandboxRecord = {
  readonly id: string;
  readonly run_id: string;
  readonly supervisor_pid: number;
  readonly runner: "bwrap" | "podman" | "kvm";
  readonly holder_pid?: number;
  readonly slot?: string;
  readonly t3_mcp: "none" | "allowlist";
  readonly host_socket: string;
  readonly control_socket: string;
  readonly runtime_dir: string;
  readonly workspace_target: string;
  readonly workspace_source: string;
  readonly airlock: boolean;
  readonly host_repo?: string;
  readonly base_commit?: string;
  readonly log: string;
  readonly started_at: string;
  readonly status: "starting" | "running" | "exited";
  readonly exit_code?: number;
};

export class ControlError extends Schema.TaggedError<ControlError>()("ControlError", {
  reason: Schema.Literals(["not_found", "not_running", "connect_failed", "bad_reply", "remote"]),
  detail: Schema.String,
}) {}

export const recordsDir = () => join(stateHome(), "sandboxes");
export const recordPath = (id: string) => join(recordsDir(), `${id}.json`);

/** Write a record through a temp file and `rename`, so readers never see half a file. */
export const writeRecord = (record: SandboxRecord) => {
  mkdirSync(recordsDir(), { recursive: true, mode: 0o700 });
  const target = recordPath(record.id);
  const temp = `${target}.${process.pid}.tmp`;
  writeFileSync(temp, `${JSON.stringify(record, null, 2)}\n`, { mode: 0o600 });
  renameSync(temp, target);
};

export const readRecord = (id: string) =>
  Effect.try({
    try: () => JSON.parse(readFileSync(recordPath(id), "utf8")) as SandboxRecord,
    catch: () => new ControlError({ reason: "not_found", detail: id }),
  });

export const listRecords = (): ReadonlyArray<SandboxRecord> => {
  if (!existsSync(recordsDir())) return [];
  return readdirSync(recordsDir())
    .filter((name) => name.endsWith(".json"))
    .flatMap((name) => {
      try {
        return [JSON.parse(readFileSync(join(recordsDir(), name), "utf8")) as SandboxRecord];
      } catch {
        return [];
      }
    });
};

export const isLive = (record: SandboxRecord) =>
  record.status !== "exited" && isPidAlive(record.supervisor_pid);

export type ControlRequest = { readonly method: string; readonly params?: Record<string, unknown> };
export type ControlReply =
  | { readonly ok: true; readonly result: unknown }
  | { readonly ok: false; readonly error: string; readonly detail?: string };

/** Send one newline-delimited JSON request to a supervisor's `host.sock` and read one reply. */
export const call = (socket: string, request: ControlRequest, timeoutMs = 30_000) =>
  Effect.tryPromise({
    try: () =>
      new Promise<ControlReply>((resolvePromise, rejectPromise) => {
        let buffer = "";
        // Settle once: `s.end()` can fire `close` synchronously after the reply arrived.
        let settled = false;
        const settle = (fn: () => void) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          fn();
        };
        const resolve = (reply: ControlReply) => settle(() => resolvePromise(reply));
        const reject = (error: unknown) => settle(() => rejectPromise(error));
        const timer = setTimeout(() => reject(new Error("timeout")), timeoutMs);
        Bun.connect({
          unix: socket,
          socket: {
            open(s) {
              s.write(`${JSON.stringify(request)}\n`);
            },
            data(s, chunk) {
              buffer += new TextDecoder().decode(chunk);
              const newline = buffer.indexOf("\n");
              if (newline === -1) return;
              try {
                resolve(JSON.parse(buffer.slice(0, newline)) as ControlReply);
              } catch (error) {
                reject(error);
              }
              s.end();
            },
            close() {
              reject(new Error("closed"));
            },
            connectError(_s, error) {
              reject(error);
            },
          },
        }).catch(reject);
      }),
    catch: (error) => new ControlError({ reason: "connect_failed", detail: String(error) }),
  }).pipe(
    Effect.flatMap((reply) =>
      reply.ok
        ? Effect.succeed(reply.result)
        : Effect.fail(
            new ControlError({
              reason: "remote",
              detail: `${reply.error}${reply.detail ? `: ${reply.detail}` : ""}`,
            }),
          ),
    ),
  );

/** Look up a running sandbox by id and call its supervisor. */
export const callSandbox = (id: string, method: string, params: Record<string, unknown> = {}) =>
  Effect.gen(function* () {
    const record = yield* readRecord(id);
    if (!isLive(record)) return yield* new ControlError({ reason: "not_running", detail: id });
    return yield* call(record.host_socket, { method, params });
  });
