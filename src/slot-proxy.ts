import { createHash, timingSafeEqual } from "node:crypto";
import {
  accessSync,
  constants as fsConstants,
  existsSync,
  linkSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";

import { Effect, Fiber, Schema } from "effect";

import { call } from "./control";
import { isSensitivePath } from "./security";
import { SlotLease } from "./spec";
import { decodeSpec, loadSpec } from "./spec";
import { up } from "./supervisor";
import {
  basicAuth,
  exec,
  isPidAlive,
  isRecord,
  parseJson,
  parseJsonRecord,
  runtimeHome,
  stateHome,
  which,
} from "./util";

export class SlotError extends Schema.TaggedError<SlotError>()("SlotError", {
  reason: Schema.Literals([
    "bad_slot",
    "busy",
    "bad_flags",
    "no_password",
    "no_opencode",
    "boot_failed",
  ]),
  detail: Schema.String,
}) {}

const SLOT = /^opencode-sbx-\d{1,3}$/;
export const isSlotName = (slot: string) => SLOT.test(slot);

export const slotsDir = () => join(stateHome(), "slots");
export const leasePath = (slot: string) => join(slotsDir(), `${slot}.json`);

export const readLease = (slot: string): SlotLease | undefined => {
  try {
    return Schema.decodeUnknownSync(SlotLease)(JSON.parse(readFileSync(leasePath(slot), "utf8")));
  } catch {
    return undefined;
  }
};

/**
 * Take the lease for `lease.slot` atomically: write a temp file, then `link(2)` it into place.
 * `link` fails with EEXIST when another process holds the slot, so two callers can never both
 * win. A lease whose holder PID is gone is stale and is replaced once.
 */
export const acquireLease = (lease: SlotLease) =>
  Effect.gen(function* () {
    if (!isSlotName(lease.slot))
      return yield* new SlotError({ reason: "bad_slot", detail: lease.slot });
    const target = leasePath(lease.slot);
    for (let attempt = 0; attempt < 2; attempt++) {
      const won = yield* Effect.sync(() => {
        mkdirSync(slotsDir(), { recursive: true, mode: 0o700 });
        const temp = `${target}.${process.pid}.${Math.random().toString(16).slice(2)}.tmp`;
        writeFileSync(temp, `${JSON.stringify(lease)}\n`, { mode: 0o600 });
        try {
          linkSync(temp, target);
          return true;
        } catch {
          return false;
        } finally {
          rmSync(temp, { force: true });
        }
      });
      if (won) return lease;
      const holder = readLease(lease.slot);
      if (holder !== undefined && isPidAlive(holder.pid)) {
        return yield* new SlotError({ reason: "busy", detail: holder.sandbox_id });
      }
      // Stale or unreadable: remove it and try once more.
      yield* Effect.sync(() => rmSync(target, { force: true }));
    }
    return yield* new SlotError({ reason: "busy", detail: "race" });
  });

/** Release a lease, but only if it still names `sandboxId`. */
export const releaseLease = (slot: string, sandboxId: string) =>
  Effect.sync(() => {
    const current = readLease(slot);
    if (current?.sandbox_id === sandboxId) rmSync(leasePath(slot), { force: true });
  });

// ---------------------------------------------------------------------------
// The proxy T3 talks to

/** OpenCode limits tool namespaces to 64 characters; T3 child ids can exceed it. */
export const serverName = (name: string) =>
  name.startsWith("t3-code-") && name.length > 64
    ? `t3-code-${createHash("sha256").update(name).digest("hex").slice(0, 32)}`
    : name;

export const requestPath = (path: string) =>
  path.replace(
    /^(\/api\/experimental\/mcp\/)([^/?]+)/,
    (_, prefix: string, name: string) =>
      `${prefix}${encodeURIComponent(serverName(decodeURIComponent(name)))}`,
  );

/**
 * T3 writes whole-server MCP grants (`<server>_*`) on session create and update. Shorten the
 * server name the same way as `requestPath`, so the grant matches the registered server.
 */
export const sessionPayload = (payload: unknown): unknown => {
  if (!isRecord(payload) || !Array.isArray(payload["permissions"])) return payload;
  return {
    ...payload,
    permissions: payload["permissions"].map((rule: unknown) => {
      const action = isRecord(rule) ? rule["action"] : undefined;
      if (!isRecord(rule) || typeof action !== "string" || !action.endsWith("_*")) return rule;
      return { ...rule, action: `${serverName(action.slice(0, -2))}_*` };
    }),
  };
};

const SESSION_PATH = /^\/api\/session(?:\/[^/]+)?$/;

const readable = (path: string) => {
  try {
    accessSync(path, fsConstants.R_OK);
    return true;
  } catch {
    return false;
  }
};

/** The spec a fallback slot sandbox uses: `./oc-sandbox.toml`, then `OC_SANDBOX_DEFAULT_SPEC`. */
export const slotSpecPath = (cwd: string, env = process.env): string | undefined => {
  const local = join(cwd, "oc-sandbox.toml");
  if (readable(local)) return local;
  const fallback = env["OC_SANDBOX_DEFAULT_SPEC"];
  return fallback !== undefined && fallback !== "" && readable(fallback) ? fallback : undefined;
};

/** Validate T3's `serve` flags: exactly `--hostname=127.0.0.1 --port=<p>`. */
export const parseServeFlags = (args: ReadonlyArray<string>) => {
  if (args.length !== 2 || args.some((arg) => !/^--(?:hostname|port)=.+$/.test(arg)))
    return undefined;
  const options = Object.fromEntries(
    args.map((arg) => {
      const at = arg.indexOf("=");
      return [arg.slice(2, at), arg.slice(at + 1)] as const;
    }),
  );
  const port = Number(options["port"]);
  if (
    options["hostname"] !== "127.0.0.1" ||
    !/^\d+$/.test(options["port"] ?? "") ||
    port < 1 ||
    port > 65535
  ) {
    return undefined;
  }
  return { hostname: "127.0.0.1", port };
};

const equal = (a: string, b: string) => {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.byteLength === right.byteLength && timingSafeEqual(left, right);
};

/** Accept HTTP Basic auth whose password is `password` (any user name). */
export const authorized = (header: string | null, password: string) => {
  if (header === null || !header.startsWith("Basic ")) return false;
  const decoded = Buffer.from(header.slice(6), "base64").toString("utf8");
  const colon = decoded.indexOf(":");
  return colon !== -1 && equal(decoded.slice(colon + 1), password);
};

const KEEPALIVE = new TextEncoder().encode(": keepalive\n\n");

/**
 * Pass an SSE stream through, adding `: keepalive` comments when it is idle. A comment is only
 * sent at an event boundary (after a blank line), so it never splits an event.
 */
export const withKeepalive = (
  body: ReadableStream<Uint8Array>,
  intervalMs: number,
  options: { readonly shouldClose?: () => boolean } = {},
) => {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let boundary = true;
  let tail = "";
  let timer: ReturnType<typeof setInterval> | undefined;
  // Set once the output stream is closed, errored or cancelled: nothing may touch `controller` after.
  let finished = false;
  const finish = (action?: () => void) => {
    if (finished) return;
    finished = true;
    clearInterval(timer);
    action?.();
  };
  return new ReadableStream<Uint8Array>({
    start(controller) {
      let last = Date.now();
      timer = setInterval(
        () => {
          if (options.shouldClose?.() === true) {
            finish(() => {
              void reader.cancel("slot_target_changed").catch(() => undefined);
              controller.close();
            });
          } else if (boundary && Date.now() - last >= intervalMs) {
            controller.enqueue(KEEPALIVE);
            last = Date.now();
          }
        },
        Math.min(250, Math.max(10, Math.floor(intervalMs / 3))),
      );
      void (async () => {
        try {
          for (;;) {
            const { done, value } = await reader.read();
            if (done || finished) break;
            controller.enqueue(value);
            last = Date.now();
            tail = (tail + decoder.decode(value, { stream: true })).slice(-4);
            boundary = tail.endsWith("\n\n") || tail.endsWith("\r\n\r\n");
          }
          finish(() => controller.close());
        } catch (error) {
          finish(() => controller.error(error));
        }
      })();
    },
    cancel(reason) {
      finish();
      return reader.cancel(reason);
    },
  });
};

export type ProxyTarget = {
  /** Unix socket that reaches the sandbox OpenCode server (the guest `control.sock`). */
  readonly controlSocket: string;
  /** The sandbox supervisor's `host.sock`, used to set the MCP upstream. */
  readonly hostSocket: string;
  readonly t3Mcp: "none" | "allowlist";
  /**
   * The sandbox OpenCode server's own password. T3's `Authorization` is checked here and always
   * dropped; when this is set, the proxy sends `Basic opencode:<this>` upstream in its place.
   */
  readonly sandboxPassword?: string;
  /**
   * Route directories in headers, queries and session bodies to the idle sandbox's one workspace.
   * A leased sandbox leaves this unset so its directory routing stays exact.
   */
  readonly fallbackDirectory?: string;
};

export type ProxyOptions = {
  readonly port: number;
  readonly password: string;
  readonly target: ProxyTarget | (() => ProxyTarget);
  readonly keepaliveMs?: number;
};

const SANDBOX_MCP_URL = "http://127.0.0.1:18773/mcp";

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

/** Rewrite an MCP registration so the sandbox reaches it only through `mcp.sock`. */
export const rewriteMcpRegistration = (body: unknown) => {
  if (!isRecord(body)) return undefined;
  const config = isRecord(body["config"]) ? body["config"] : body;
  const url = config["url"];
  if (typeof url !== "string" || config["type"] === "local") return undefined;
  const headers = isRecord(config["headers"]) ? config["headers"] : {};
  const rewritten = { ...config, url: SANDBOX_MCP_URL, headers: {} };
  return {
    upstream: { url, headers },
    body: config === body ? rewritten : { ...body, config: rewritten },
  };
};

export const startSlotProxy = (options: ProxyOptions) => {
  const keepaliveMs = options.keepaliveMs ?? 15_000;
  const { target: configured } = options;
  const resolveTarget = typeof configured === "function" ? configured : () => configured;
  const forward = async (
    target: ProxyTarget,
    request: Request,
    path: string,
    body: BodyInit | undefined,
  ) => {
    const headers = new Headers(request.headers);
    for (const name of [
      "host",
      "authorization",
      "connection",
      "content-length",
      "transfer-encoding",
    ])
      headers.delete(name);
    if (target.fallbackDirectory !== undefined && headers.has("x-opencode-directory")) {
      headers.set("x-opencode-directory", encodeURIComponent(target.fallbackDirectory));
    }
    if (target.sandboxPassword !== undefined) {
      headers.set("authorization", basicAuth(target.sandboxPassword));
    }
    let upstream: Response;
    try {
      upstream = await fetch(`http://localhost${path}`, {
        unix: target.controlSocket,
        method: request.method,
        headers,
        ...(body === undefined ? {} : { body }),
        redirect: "manual",
        signal: request.signal,
      });
    } catch {
      return json(502, { error: "sandbox_unreachable" });
    }
    const responseHeaders = new Headers(upstream.headers);
    for (const name of ["content-length", "content-encoding", "transfer-encoding", "connection"])
      responseHeaders.delete(name);
    const sse = (upstream.headers.get("content-type") ?? "").includes("text/event-stream");
    const stream =
      sse && upstream.body !== null
        ? withKeepalive(upstream.body, keepaliveMs, {
            shouldClose: () => resolveTarget().controlSocket !== target.controlSocket,
          })
        : upstream.body;
    return new Response(stream, { status: upstream.status, headers: responseHeaders });
  };

  const handler = async (request: Request): Promise<Response> => {
    if (!authorized(request.headers.get("authorization"), options.password)) {
      return new Response("unauthorized", {
        status: 401,
        headers: { "www-authenticate": 'Basic realm="opencode"' },
      });
    }
    const target = resolveTarget();
    const url = new URL(request.url);
    if (target.fallbackDirectory !== undefined) {
      for (const param of ["directory", "location[directory]"]) {
        if (url.searchParams.has(param)) url.searchParams.set(param, target.fallbackDirectory);
      }
    }
    let path: string;
    try {
      path = `${requestPath(url.pathname)}${url.search}`;
    } catch {
      return json(400, { error: "bad_path" });
    }
    const mcp = url.pathname.startsWith("/api/experimental/mcp/");
    if (mcp && (request.method === "PUT" || request.method === "POST")) {
      if (target.t3Mcp === "none") return json(403, { error: "t3_mcp_disabled" });
      const parsed = parseJson(await request.text());
      if (parsed === undefined) return json(400, { error: "invalid_json" });
      const rewrite = rewriteMcpRegistration(parsed.value);
      if (rewrite === undefined) return json(501, { error: "unsupported_mcp_config" });
      const set = await Effect.runPromise(
        call(target.hostSocket, {
          method: "set_mcp_upstream",
          params: rewrite.upstream,
        }).pipe(
          Effect.as(true),
          Effect.orElseSucceed(() => false),
        ),
      );
      if (!set) return json(502, { error: "mcp_gate_unavailable" });
      return forward(target, request, path, JSON.stringify(rewrite.body));
    }
    const body =
      request.method === "GET" || request.method === "HEAD"
        ? undefined
        : await request.arrayBuffer();
    const rewriteGrants = target.t3Mcp === "allowlist" && SESSION_PATH.test(url.pathname);
    // T3 moves sessions on resume and fork. Only move takes the directory at the top level.
    const move = /^\/api\/session\/[^/]+\/move$/.test(url.pathname);
    const rewriteDirectory =
      target.fallbackDirectory !== undefined &&
      request.method === "POST" &&
      (move ||
        url.pathname === "/api/session" ||
        url.pathname === "/api/experimental/session/import");
    if (
      body !== undefined &&
      (rewriteDirectory || rewriteGrants) &&
      /^application\/json\s*(?:;|$)/i.test(request.headers.get("content-type") ?? "")
    ) {
      const payload = parseJsonRecord(new TextDecoder().decode(body));
      if (payload === undefined) return forward(target, request, path, body);
      const location = move ? payload : payload["location"];
      const hasDirectory =
        rewriteDirectory && isRecord(location) && typeof location["directory"] === "string";
      if (hasDirectory) location["directory"] = target.fallbackDirectory;
      const updated = rewriteGrants ? sessionPayload(payload) : payload;
      if (hasDirectory || updated !== payload)
        return forward(target, request, path, JSON.stringify(updated));
    }
    return forward(target, request, path, body);
  };

  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: options.port,
    fetch: (request, self) => {
      self.timeout(request, 0);
      return handler(request);
    },
  });
  return { port: server.port ?? options.port, stop: () => server.stop(true) };
};

// ---------------------------------------------------------------------------
// `oc-sandbox slot-serve <slot> ...`: what T3 runs in place of `opencode`

const hostOpencode = () => {
  const fixed = "/usr/lib/opencode/opencode";
  return existsSync(fixed) ? fixed : which("opencode");
};

/** `--version`: report the host OpenCode version so T3's version gate passes. */
const delegateVersion = () =>
  Effect.gen(function* () {
    const binary = hostOpencode();
    if (binary === undefined)
      return yield* new SlotError({ reason: "no_opencode", detail: "opencode" });
    const result = yield* exec([binary, "--version"]);
    return result.stdout;
  });

/**
 * Where a fallback sandbox starts. T3 probes `opencode-sbx-N` from `$HOME` to load
 * `/api/config/providers`; a sensitive base such as `$HOME` would be denied, and must stay hidden.
 * So it gets a fresh, empty, private scratch directory and no airlock copy instead.
 */
export const fallbackBase = (slot: string, cwd: string) =>
  isSensitivePath(cwd)
    ? { baseDir: join(runtimeHome(), `${slot}-scratch-${process.pid}`), scratch: true }
    : { baseDir: cwd, scratch: false };

/**
 * Wait until the sandbox's OpenCode server accepts HTTP requests on `controlSocket` and has
 * populated `/api/provider` (or `emptyGraceMs` has elapsed after the first HTTP 200, for specs
 * with no configured LLM providers). Prevents T3 from probing the slot before OpenCode finishes
 * binding 127.0.0.1:4096 and loading its provider catalog.
 */
export const waitForUpstreamReady = async (
  controlSocket: string,
  sandboxPassword: string | undefined,
  options: {
    readonly timeoutMs?: number;
    readonly intervalMs?: number;
    readonly emptyGraceMs?: number;
  } = {},
): Promise<boolean> => {
  const timeoutMs = options.timeoutMs ?? 15_000;
  const intervalMs = options.intervalMs ?? 100;
  const emptyGraceMs = options.emptyGraceMs ?? 2_000;
  const deadline = Date.now() + timeoutMs;
  const headers =
    sandboxPassword === undefined ? {} : { authorization: basicAuth(sandboxPassword) };
  let firstOkAt: number | undefined;
  while (Date.now() < deadline) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) break;
    // A refused socket means the guest OpenCode server is still starting up.
    const response = await fetch("http://localhost/api/provider", {
      unix: controlSocket,
      headers,
      signal: AbortSignal.timeout(remaining),
    }).catch(() => undefined);
    if (response?.status === 200) {
      firstOkAt ??= Date.now();
      const body = await response.json().then(
        (value: unknown) => ({ value }),
        () => undefined,
      );
      if (body === undefined) return true;
      const data = isRecord(body.value) ? body.value["data"] : undefined;
      if (Array.isArray(data) && data.length > 0) return true;
      if (Date.now() - firstOkAt >= emptyGraceMs) return true;
    }
    await Bun.sleep(intervalMs);
  }
  return firstOkAt !== undefined;
};

const leaseToTarget = (lease: SlotLease): ProxyTarget => ({
  controlSocket: lease.control_socket,
  hostSocket: lease.host_socket,
  t3Mcp: lease.t3_mcp,
  ...(lease.sandbox_password === undefined ? {} : { sandboxPassword: lease.sandbox_password }),
});

/**
 * Serve slot `slot` for T3. On every request, route to whichever live sandbox currently holds the
 * slot lease (`oc-sandbox up --slot <slot>`). When no external sandbox holds the lease, keep a
 * lightweight fallback sandbox alive (without taking the slot lease file) so T3's provider and
 * model probes succeed while `oc-sandbox up --slot <slot>` can claim the slot at any time.
 */
export const slotServe = (
  slot: string,
  args: ReadonlyArray<string>,
  options: { readonly cwd?: string } = {},
) =>
  Effect.gen(function* () {
    if (!isSlotName(slot)) return yield* new SlotError({ reason: "bad_slot", detail: slot });
    if (args[0] === "--version" || args[0] === "-v") {
      process.stdout.write(yield* delegateVersion());
      return 0;
    }
    if (args[0] !== "serve")
      return yield* new SlotError({ reason: "bad_flags", detail: "expected serve" });
    const flags = parseServeFlags(args.slice(1));
    if (flags === undefined)
      return yield* new SlotError({ reason: "bad_flags", detail: "hostname/port" });
    const password = process.env["OPENCODE_PASSWORD"];
    if (password === undefined || password === "") {
      return yield* new SlotError({ reason: "no_password", detail: "OPENCODE_PASSWORD" });
    }

    const existing = readLease(slot);
    let fallbackTarget: ProxyTarget;
    let fallback: Fiber.Fiber<unknown, unknown> | undefined;
    if (existing !== undefined && isPidAlive(existing.pid)) {
      fallbackTarget = leaseToTarget(existing);
    } else {
      const cwd = options.cwd ?? process.cwd();
      const specPath = slotSpecPath(cwd);
      const spec =
        specPath === undefined
          ? yield* decodeSpec({ name: slot, workspace: ".", t3_mcp: "none" })
          : yield* loadSpec(specPath);
      const base = fallbackBase(slot, cwd);
      if (base.scratch) mkdirSync(base.baseDir, { recursive: true, mode: 0o700 });
      const ready = Promise.withResolvers<ProxyTarget>();
      fallback = Effect.runFork(
        up({
          spec: base.scratch ? { ...spec, airlock: false } : spec,
          baseDir: base.baseDir,
          slot,
          onReady: (record, _plane, access) => {
            ready.resolve({
              controlSocket: record.control_socket,
              hostSocket: record.host_socket,
              t3Mcp: spec.t3_mcp,
              sandboxPassword: access.serverPassword,
              fallbackDirectory: record.workspace_target,
            });
          },
        }).pipe(
          Effect.ensuring(
            Effect.sync(() => {
              ready.reject(new Error("sandbox exited"));
              if (base.scratch) rmSync(base.baseDir, { recursive: true, force: true });
            }),
          ),
        ),
      );
      fallbackTarget = yield* Effect.tryPromise({
        try: () => ready.promise,
        catch: (error) => new SlotError({ reason: "boot_failed", detail: String(error) }),
      });
    }
    const readyUp = yield* Effect.promise(() =>
      waitForUpstreamReady(fallbackTarget.controlSocket, fallbackTarget.sandboxPassword),
    );
    if (!readyUp) {
      if (fallback !== undefined) yield* Fiber.interrupt(fallback);
      return yield* new SlotError({ reason: "boot_failed", detail: "opencode_not_ready" });
    }
    const proxy = startSlotProxy({
      port: flags.port,
      password,
      target: () => {
        const live = readLease(slot);
        return live !== undefined && isPidAlive(live.pid) ? leaseToTarget(live) : fallbackTarget;
      },
    });
    // T3 waits for this line.
    console.log(`opencode server listening on http://127.0.0.1:${proxy.port}`);
    const done = Promise.withResolvers<number>();
    for (const signal of ["SIGTERM", "SIGINT"] as const) process.on(signal, () => done.resolve(0));
    if (fallback !== undefined) {
      const fiber = fallback;
      void Effect.runPromise(Fiber.await(fiber)).then(() => done.resolve(1));
    }
    const code = yield* Effect.promise(() => done.promise);
    void proxy.stop();
    if (fallback !== undefined) {
      yield* Fiber.interrupt(fallback);
    }
    return code;
  });
