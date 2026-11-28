import { createHash, randomUUID } from "node:crypto";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";

import { Effect, Schema } from "effect";

export const VERSION = "0.1.0";

export class CommandFailed extends Schema.TaggedError<CommandFailed>()("CommandFailed", {
  command: Schema.String,
  exit_code: Schema.Number,
  stderr: Schema.String,
}) {}

export type ExecResult = {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
};

export type ExecOptions = {
  readonly cwd?: string;
  readonly env?: Record<string, string | undefined>;
  readonly stdin?: string;
};

/** Run a command and collect its output. Never fails; check `code`. */
export const exec = (argv: ReadonlyArray<string>, options: ExecOptions = {}) =>
  Effect.promise(async (): Promise<ExecResult> => {
    try {
      const child = Bun.spawn([...argv], {
        ...(options.cwd === undefined ? {} : { cwd: options.cwd }),
        env: options.env ?? process.env,
        stdin: options.stdin === undefined ? "ignore" : new TextEncoder().encode(options.stdin),
        stdout: "pipe",
        stderr: "pipe",
      });
      const [stdout, stderr, code] = await Promise.all([
        new Response(child.stdout).text(),
        new Response(child.stderr).text(),
        child.exited,
      ]);
      return { code, stdout, stderr };
    } catch (error) {
      return { code: 127, stdout: "", stderr: String(error) };
    }
  });

/** Run a command and fail with `CommandFailed` on a non-zero exit. */
export const execOk = (argv: ReadonlyArray<string>, options: ExecOptions = {}) =>
  exec(argv, options).pipe(
    Effect.flatMap((result) =>
      result.code === 0
        ? Effect.succeed(result)
        : Effect.fail(
            new CommandFailed({
              command: argv[0] ?? "",
              exit_code: result.code,
              stderr: result.stderr.slice(-2000),
            }),
          ),
    ),
  );

export const which = (name: string) => Bun.which(name) ?? undefined;

export const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");

/** A 16-hex-digit SHA-256 prefix, for values that must not leave the host. */
export const hash16 = (value: string) => (value === "" ? "" : sha256(value).slice(0, 16));

export const runId = () => randomUUID().replaceAll("-", "");

export const nowIso = () => new Date().toISOString();

export const stateHome = () =>
  join(process.env.XDG_STATE_HOME ?? join(homedir(), ".local", "state"), "oc-sandbox");

export const runtimeHome = () =>
  join(
    process.env.XDG_RUNTIME_DIR ?? join(tmpdir(), `oc-sandbox-${process.getuid?.() ?? 0}`),
    "oc-sandbox",
  );

/** Per-sandbox runtime directory layout. */
export const sandboxPaths = (id: string) => {
  const root = join(runtimeHome(), id);
  return {
    root,
    hostSocket: join(root, "host.sock"),
    sockDir: join(root, "sock"),
    guestDir: join(root, "guest"),
    live: join(root, "live"),
    out: join(root, "out"),
    home: join(root, "home"),
    config: join(root, "opencode.json"),
    workspace: join(stateHome(), "workspaces", id),
    record: join(stateHome(), "sandboxes", `${id}.json`),
  };
};
export type SandboxPaths = ReturnType<typeof sandboxPaths>;

export const isPidAlive = (pid: number) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

/** Parse `30s`, `10m`, `2h`, `1d` or plain milliseconds. */
export const parseTtl = (text: string): number | undefined => {
  const match = /^(\d+)(ms|s|m|h|d)?$/.exec(text.trim());
  if (match === null) return undefined;
  const value = Number(match[1]);
  const unit = match[2] ?? "ms";
  const scale: Record<string, number> = { ms: 1, s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 };
  return value * (scale[unit] ?? 1);
};
