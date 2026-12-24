import { chmodSync, readFileSync, rmSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

import type { Server, Socket } from "bun";
import { Effect, Schema } from "effect";

import { type Listener, relay } from "./relay";
import {
  EgressDenied,
  checkEgress,
  isMcpToolAllowed,
  isSensitivePort,
  type Resolver,
  systemResolver,
} from "./security";
import type { CapabilityPolicy, LlmSpec } from "./spec";

/** The live policy. The plane reads it on every request, so updates apply at once. */
export class PolicyStore {
  constructor(private current: CapabilityPolicy) {}
  get(): CapabilityPolicy {
    return this.current;
  }
  update(f: (policy: CapabilityPolicy) => CapabilityPolicy) {
    this.current = f(this.current);
    return this.current;
  }
}

export type McpUpstream = {
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
};

export type PlaneOptions = {
  readonly sockDir: string;
  readonly guestDir: string;
  readonly policy: PolicyStore;
  readonly llm?: LlmSpec;
  readonly mcpUpstream?: McpUpstream;
  readonly resolver?: Resolver;
  readonly fetch?: typeof fetch;
};

export class PlaneError extends Schema.TaggedError<PlaneError>()("PlaneError", {
  reason: Schema.Literals(["port_denied", "guest_unreachable", "not_granted"]),
  detail: Schema.String,
}) {}

const expandHome = (path: string) =>
  path.startsWith("~/") ? join(homedir(), path.slice(2)) : path;

const HOP_BY_HOP = [
  "connection",
  "keep-alive",
  "transfer-encoding",
  "upgrade",
  "proxy-authorization",
  "te",
  "trailer",
];
const CLIENT_SECRETS = ["authorization", "x-api-key", "cookie", "api-key", "x-goog-api-key"];

const jsonResponse = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

const responseHeaders = (upstream: Response) => {
  const headers = new Headers(upstream.headers);
  for (const name of [...HOP_BY_HOP, "content-encoding", "content-length", "set-cookie"])
    headers.delete(name);
  return headers;
};

// ---------------------------------------------------------------------------
// llm.sock

/** Decide whether an LLM request may pass: exact path allowlist, then model allowlist. */
export const llmDecision = (
  policy: CapabilityPolicy,
  method: string,
  path: string,
  body: unknown,
):
  | { readonly ok: true }
  | { readonly ok: false; readonly status: number; readonly reason: string } => {
  if (!policy.llm_paths.includes(path))
    return { ok: false, status: 404, reason: "path_not_allowed" };
  if (method === "GET") return { ok: true };
  const model =
    typeof body === "object" && body !== null && "model" in body ? body.model : undefined;
  if (typeof model !== "string") return { ok: false, status: 400, reason: "model_missing" };
  if (!policy.models.includes(model))
    return { ok: false, status: 403, reason: "model_not_allowed" };
  return { ok: true };
};

const llmHandler =
  (options: Pick<PlaneOptions, "policy" | "llm" | "fetch">) =>
  async (request: Request): Promise<Response> => {
    const llm = options.llm;
    if (llm === undefined) return jsonResponse(503, { error: "llm_not_configured" });
    const url = new URL(request.url);
    const text = request.method === "GET" ? "" : await request.text();
    let body: unknown;
    try {
      body = text === "" ? undefined : JSON.parse(text);
    } catch {
      return jsonResponse(400, { error: "invalid_json" });
    }
    const decision = llmDecision(options.policy.get(), request.method, url.pathname, body);
    if (!decision.ok) return jsonResponse(decision.status, { error: decision.reason });
    const headers = new Headers(request.headers);
    for (const name of [...HOP_BY_HOP, ...CLIENT_SECRETS, "host", "content-length"])
      headers.delete(name);
    if (llm.key_file !== undefined) {
      const key = readFileSync(expandHome(llm.key_file), "utf8").trim();
      if (llm.key_header === "x-api-key") headers.set("x-api-key", key);
      else headers.set("authorization", `Bearer ${key}`);
    }
    const doFetch = options.fetch ?? fetch;
    const send = (base: string) =>
      doFetch(`${base.replace(/\/$/, "")}${url.pathname}${url.search}`, {
        method: request.method,
        headers,
        ...(text === "" ? {} : { body: text }),
        redirect: "manual",
      });
    let upstream: Response | undefined;
    try {
      upstream = await send(llm.upstream);
    } catch {
      upstream = undefined;
    }
    if ((upstream === undefined || upstream.status >= 500) && llm.fallback !== undefined) {
      try {
        upstream = await send(llm.fallback);
      } catch {
        upstream = undefined;
      }
    }
    if (upstream === undefined) return jsonResponse(502, { error: "upstream_unreachable" });
    return new Response(upstream.body, {
      status: upstream.status,
      headers: responseHeaders(upstream),
    });
  };

// ---------------------------------------------------------------------------
// egress.sock (HTTP CONNECT)

const encoder = new TextEncoder();

/** Parse `CONNECT host:port HTTP/1.1` from the start of a connection. */
export const parseConnect = (
  first: Uint8Array,
): { readonly host: string; readonly port: number; readonly rest: Uint8Array } | undefined => {
  const text = new TextDecoder().decode(first);
  const end = text.indexOf("\r\n\r\n");
  if (end === -1) return undefined;
  const match = /^CONNECT ([^\s:]+|\[[0-9a-fA-F:.]+\]):(\d{1,5}) HTTP\/1\.[01]\r\n/.exec(text);
  if (match === null) return undefined;
  const port = Number(match[2]);
  if (port < 1 || port > 65535) return undefined;
  const headerBytes = encoder.encode(text.slice(0, end + 4)).byteLength;
  return { host: match[1] ?? "", port, rest: first.subarray(headerBytes) };
};

export const egressHandshake =
  (policy: PolicyStore, resolver: Resolver = systemResolver, onDeny?: (reason: string) => void) =>
  async (first: Uint8Array) => {
    const request = parseConnect(first);
    if (request === undefined) {
      onDeny?.("bad_request");
      return {
        reply: encoder.encode("HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n"),
      };
    }
    const result = await Effect.runPromise(
      checkEgress(request.host, request.port, policy.get().egress_domains, resolver).pipe(
        Effect.map((address) => ({ address })),
        Effect.catchTag("EgressDenied", (denied: EgressDenied) =>
          Effect.succeed({ denied: denied.reason }),
        ),
      ),
    );
    if ("denied" in result) {
      onDeny?.(result.denied);
      return {
        reply: encoder.encode(
          `HTTP/1.1 403 Forbidden\r\nX-OC-Sandbox-Reason: ${result.denied}\r\nConnection: close\r\n\r\n`,
        ),
      };
    }
    return {
      target: { hostname: result.address, port: request.port },
      reply: encoder.encode("HTTP/1.1 200 Connection Established\r\n\r\n"),
      forward: request.rest,
    };
  };

// ---------------------------------------------------------------------------
// mcp.sock (L7 JSON-RPC filter)

const JsonRpc = Schema.Struct({
  jsonrpc: Schema.optionalKey(Schema.String),
  id: Schema.optionalKey(Schema.Unknown),
  method: Schema.optionalKey(Schema.String),
  params: Schema.optionalKey(Schema.Unknown),
});
type JsonRpc = typeof JsonRpc.Type;
const isBatch = Schema.is(Schema.NonEmptyArray(JsonRpc));

const toolName = (message: JsonRpc) =>
  typeof message.params === "object" && message.params !== null && "name" in message.params
    ? String(message.params.name)
    : "";

/** Return the ids of `tools/call` messages that the allowlist refuses. */
export const deniedCalls = (messages: ReadonlyArray<JsonRpc>, allowlist: ReadonlyArray<string>) =>
  messages.filter((m) => m.method === "tools/call" && !isMcpToolAllowed(toolName(m), allowlist));

/** Drop every tool that is not allowlisted (or is hard-blocked) from a `tools/list` result. */
export const filterToolsResult = (message: unknown, allowlist: ReadonlyArray<string>): unknown => {
  if (typeof message !== "object" || message === null || !("result" in message)) return message;
  const result = message.result;
  if (
    typeof result !== "object" ||
    result === null ||
    !("tools" in result) ||
    !Array.isArray(result.tools)
  ) {
    return message;
  }
  const tools = result.tools.filter(
    (tool: unknown) =>
      typeof tool === "object" &&
      tool !== null &&
      "name" in tool &&
      isMcpToolAllowed(String(tool.name), allowlist),
  );
  return { ...message, result: { ...result, tools } };
};

const filterSse = (body: ReadableStream<Uint8Array>, allowlist: () => ReadonlyArray<string>) => {
  const decoder = new TextDecoder();
  let buffer = "";
  const rewrite = (event: string) =>
    event
      .split("\n")
      .map((line) => {
        if (!line.startsWith("data:")) return line;
        try {
          return `data: ${JSON.stringify(filterToolsResult(JSON.parse(line.slice(5)), allowlist()))}`;
        } catch {
          return line;
        }
      })
      .join("\n");
  return body.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        buffer += decoder.decode(chunk, { stream: true });
        for (let end = buffer.indexOf("\n\n"); end !== -1; end = buffer.indexOf("\n\n")) {
          controller.enqueue(encoder.encode(`${rewrite(buffer.slice(0, end))}\n\n`));
          buffer = buffer.slice(end + 2);
        }
      },
      flush(controller) {
        if (buffer !== "") controller.enqueue(encoder.encode(rewrite(buffer)));
      },
    }),
  );
};

const mcpHandler =
  (options: Pick<PlaneOptions, "policy" | "fetch">, upstream: () => McpUpstream | undefined) =>
  async (request: Request): Promise<Response> => {
    const target = upstream();
    const allow = () => options.policy.get().mcp_tools;
    const text = request.method === "POST" ? await request.text() : "";
    if (request.method === "POST") {
      let parsed: unknown;
      try {
        parsed = JSON.parse(text);
      } catch {
        return jsonResponse(400, {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "parse error" },
        });
      }
      const messages: unknown = Array.isArray(parsed) ? parsed : [parsed];
      if (!isBatch(messages)) {
        return jsonResponse(400, {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: "invalid request" },
        });
      }
      const denied = deniedCalls(messages, allow());
      if (denied.length > 0) {
        const errors = denied.map((m) => ({
          jsonrpc: "2.0",
          id: m.id ?? null,
          error: { code: -32601, message: "tool not allowed by oc-sandbox policy" },
        }));
        return jsonResponse(200, Array.isArray(parsed) ? errors : errors[0]);
      }
    }
    if (target === undefined) {
      return jsonResponse(503, {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32603, message: "no MCP upstream" },
      });
    }
    const headers = new Headers();
    for (const name of [
      "accept",
      "content-type",
      "mcp-session-id",
      "mcp-protocol-version",
      "last-event-id",
    ]) {
      const value = request.headers.get(name);
      if (value !== null) headers.set(name, value);
    }
    for (const [name, value] of Object.entries(target.headers)) headers.set(name, value);
    const doFetch = options.fetch ?? fetch;
    let response: Response;
    try {
      response = await doFetch(target.url, {
        method: request.method,
        headers,
        ...(text === "" ? {} : { body: text }),
        redirect: "manual",
      });
    } catch {
      return jsonResponse(502, {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32603, message: "upstream unreachable" },
      });
    }
    const out = responseHeaders(response);
    const type = response.headers.get("content-type") ?? "";
    if (type.includes("text/event-stream") && response.body !== null) {
      return new Response(filterSse(response.body, allow), {
        status: response.status,
        headers: out,
      });
    }
    if (type.includes("application/json")) {
      const json: unknown = await response.json();
      const filtered = Array.isArray(json)
        ? json.map((m) => filterToolsResult(m, allow()))
        : filterToolsResult(json, allow());
      return new Response(JSON.stringify(filtered), { status: response.status, headers: out });
    }
    return new Response(response.body, { status: response.status, headers: out });
  };

// ---------------------------------------------------------------------------
// shim.sock: the host side of the guest tunnel channel

type ShimSide = { buffer: string };

class ShimChannel {
  private socket: Socket<ShimSide> | undefined;
  private waiting: Array<(ok: boolean) => void> = [];
  private ready: Array<() => void> = [];

  attach(socket: Socket<ShimSide>) {
    this.socket = socket;
    for (const resolve of this.ready.splice(0)) resolve();
  }
  detach(socket: Socket<ShimSide>) {
    if (this.socket === socket) this.socket = undefined;
    for (const resolve of this.waiting.splice(0)) resolve(false);
  }
  reply(ok: boolean) {
    this.waiting.shift()?.(ok);
  }
  connected() {
    return this.socket !== undefined;
  }
  waitReady(timeoutMs: number) {
    if (this.socket !== undefined) return Promise.resolve(true);
    return new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => resolve(false), timeoutMs);
      this.ready.push(() => {
        clearTimeout(timer);
        resolve(true);
      });
    });
  }
  async send(command: unknown, timeoutMs = 5000): Promise<boolean> {
    if (!(await this.waitReady(timeoutMs))) return false;
    const socket = this.socket;
    if (socket === undefined) return false;
    return new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => resolve(false), timeoutMs);
      this.waiting.push((ok) => {
        clearTimeout(timer);
        resolve(ok);
      });
      socket.write(`${JSON.stringify(command)}\n`);
    });
  }
}

// ---------------------------------------------------------------------------
// The plane

export type Plane = {
  readonly policy: PolicyStore;
  readonly setMcpUpstream: (upstream: McpUpstream | undefined) => void;
  readonly openPortOut: (port: number) => Effect.Effect<string, PlaneError>;
  readonly openPortIn: (port: number) => Effect.Effect<number, PlaneError>;
  readonly closePort: (dir: "in" | "out", port: number) => Effect.Effect<void>;
  /** Tell the guest to start the workload. False when the guest does not answer. */
  readonly release: () => Effect.Effect<boolean>;
  readonly guestConnected: () => boolean;
  readonly deniedCount: () => number;
  readonly stop: () => void;
};

const serveUnix = (
  path: string,
  handler: (request: Request) => Promise<Response>,
): Server<undefined> => {
  rmSync(path, { force: true });
  const server = Bun.serve({
    unix: path,
    fetch: (request, self) => {
      // SSE and long completions must not hit Bun's 10 s idle timeout.
      self.timeout(request, 0);
      return handler(request);
    },
  });
  chmodSync(path, 0o666);
  return server;
};

/** Start every host socket server for one sandbox. */
export const startPlane = (options: PlaneOptions) =>
  Effect.sync((): Plane => {
    let mcpUpstream = options.mcpUpstream;
    let denied = 0;
    const servers: Array<{ stop: (force?: boolean) => unknown }> = [];
    servers.push(serveUnix(join(options.sockDir, "llm.sock"), llmHandler(options)));
    servers.push(
      serveUnix(
        join(options.sockDir, "mcp.sock"),
        mcpHandler(options, () => mcpUpstream),
      ),
    );
    const egress = relay({ unix: join(options.sockDir, "egress.sock") }, () => undefined, {
      handshake: egressHandshake(options.policy, options.resolver, () => {
        denied += 1;
      }),
      socketMode: 0o666,
    });
    servers.push(egress);

    const shim = new ShimChannel();
    const shimPath = join(options.sockDir, "shim.sock");
    rmSync(shimPath, { force: true });
    const shimServer = Bun.listen<ShimSide>({
      unix: shimPath,
      socket: {
        open(socket) {
          socket.data = { buffer: "" };
          shim.attach(socket);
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
            shim.reply(line.includes('"ok":true'));
          }
        },
        close(socket) {
          shim.detach(socket);
        },
      },
    });
    chmodSync(shimPath, 0o666);
    servers.push(shimServer);

    const tunnels = new Map<string, Listener>();
    const openPortOut = (port: number) =>
      Effect.gen(function* () {
        if (isSensitivePort(port))
          return yield* new PlaneError({ reason: "port_denied", detail: String(port) });
        const path = join(options.sockDir, `port-out-${port}.sock`);
        if (!tunnels.has(`out:${port}`)) {
          tunnels.set(
            `out:${port}`,
            relay(
              { unix: path },
              () =>
                options.policy.get().ports_out.includes(port) && !isSensitivePort(port)
                  ? { hostname: "127.0.0.1", port }
                  : undefined,
              { socketMode: 0o666 },
            ),
          );
        }
        const ok = yield* Effect.promise(() => shim.send({ op: "open", dir: "out", port }));
        if (!ok)
          return yield* new PlaneError({ reason: "guest_unreachable", detail: String(port) });
        return path;
      });
    const openPortIn = (port: number) =>
      Effect.gen(function* () {
        const ok = yield* Effect.promise(() => shim.send({ op: "open", dir: "in", port }));
        if (!ok)
          return yield* new PlaneError({ reason: "guest_unreachable", detail: String(port) });
        const existing = tunnels.get(`in:${port}`);
        if (existing !== undefined && "port" in existing.endpoint) return existing.endpoint.port;
        const listener = relay({ hostname: "127.0.0.1", port: 0 }, () =>
          options.policy.get().ports_in.includes(port)
            ? { unix: join(options.guestDir, `port-in-${port}.sock`) }
            : undefined,
        );
        tunnels.set(`in:${port}`, listener);
        return "port" in listener.endpoint ? listener.endpoint.port : 0;
      });
    const closePort = (dir: "in" | "out", port: number) =>
      Effect.promise(async () => {
        tunnels.get(`${dir}:${port}`)?.stop();
        tunnels.delete(`${dir}:${port}`);
        await shim.send({ op: "close", dir, port }, 1000);
      });

    return {
      policy: options.policy,
      setMcpUpstream: (upstream) => {
        mcpUpstream = upstream;
      },
      openPortOut,
      openPortIn,
      closePort,
      release: () => Effect.promise(() => shim.send({ op: "start" })),
      guestConnected: () => shim.connected(),
      deniedCount: () => denied,
      stop: () => {
        for (const tunnel of tunnels.values()) tunnel.stop();
        for (const server of servers) server.stop(true);
        for (const name of ["llm.sock", "mcp.sock", "egress.sock", "shim.sock"]) {
          rmSync(join(options.sockDir, name), { force: true });
        }
      },
    };
  });
