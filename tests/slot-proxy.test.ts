import { mkdtempSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterEach, describe, expect, it } from "@effect/vitest";
import { Effect } from "effect";

import { call } from "../src/control";
import {
  acquireLease,
  authorized,
  fallbackBase,
  parseServeFlags,
  readLease,
  releaseLease,
  requestPath,
  rewriteMcpRegistration,
  serverName,
  sessionPayload,
  slotSpecPath,
  startSlotProxy,
  waitForUpstreamReady,
  withKeepalive,
} from "../src/slot-proxy";
import type { SlotLease } from "../src/spec";
import { serveControl } from "../src/supervisor";

const header = (user: string, pass: string) =>
  `Basic ${Buffer.from(`${user}:${pass}`).toString("base64")}`;

const lease = (overrides: Partial<SlotLease> = {}): SlotLease => ({
  slot: "opencode-sbx-1",
  sandbox_id: "sbx-a",
  pid: process.pid,
  control_socket: "/nonexistent/control.sock",
  host_socket: "/nonexistent/host.sock",
  t3_mcp: "none",
  leased_at: new Date().toISOString(),
  ...overrides,
});

describe("slot lease", () => {
  it.effect("is exclusive while the holder lives, and only the holder releases it", () =>
    Effect.gen(function* () {
      yield* acquireLease(lease());
      const busy = yield* Effect.flip(acquireLease(lease({ sandbox_id: "sbx-b" })));
      expect(busy.reason).toBe("busy");
      yield* releaseLease("opencode-sbx-1", "sbx-b");
      expect(readLease("opencode-sbx-1")?.sandbox_id).toBe("sbx-a");
      yield* releaseLease("opencode-sbx-1", "sbx-a");
      expect(readLease("opencode-sbx-1")).toBeUndefined();
    }),
  );

  it.effect("replaces a lease whose holder is gone", () =>
    Effect.gen(function* () {
      const dead = Bun.spawnSync(["true"]).pid;
      yield* acquireLease(lease({ slot: "opencode-sbx-2", pid: dead, sandbox_id: "sbx-dead" }));
      const taken = yield* acquireLease(lease({ slot: "opencode-sbx-2", sandbox_id: "sbx-new" }));
      expect(taken.sandbox_id).toBe("sbx-new");
    }),
  );

  it.effect("rejects slot names outside opencode-sbx-<N>", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(acquireLease(lease({ slot: "opencode-main" })));
      expect(error.reason).toBe("bad_slot");
    }),
  );

  it("has exactly one winner when many processes race", async () => {
    const startAt = Date.now() + 1500;
    const contenders = Array.from({ length: 8 }, () =>
      Bun.spawn(
        ["bun", join(dirname(fileURLToPath(import.meta.url)), "fixtures", "lease-race.ts")],
        {
          env: { ...process.env, RACE_START_AT: String(startAt) },
          stdout: "pipe",
          stderr: "inherit",
        },
      ),
    );
    const results = await Promise.all(
      contenders.map(async (p) => (await new Response(p.stdout).text()).trim()),
    );
    expect(results.filter((r) => r === "won")).toHaveLength(1);
    expect(results.filter((r) => r === "busy")).toHaveLength(7);
  });
});

describe("serve flags and names", () => {
  it("accepts only T3's loopback serve flags", () => {
    expect(parseServeFlags(["--hostname=127.0.0.1", "--port=4123"])).toEqual({
      hostname: "127.0.0.1",
      port: 4123,
    });
    expect(parseServeFlags(["--port=4123", "--hostname=127.0.0.1"])).toEqual({
      hostname: "127.0.0.1",
      port: 4123,
    });
    expect(parseServeFlags(["--hostname=0.0.0.0", "--port=4123"])).toBeUndefined();
    expect(parseServeFlags(["--hostname=127.0.0.1", "--port=99999"])).toBeUndefined();
    expect(parseServeFlags(["--hostname=127.0.0.1"])).toBeUndefined();
    expect(parseServeFlags(["--hostname=127.0.0.1", "--port=1", "--extra=1"])).toBeUndefined();
  });

  it("shortens long T3 MCP server names in request paths", () => {
    const long = `t3-code-${"x".repeat(70)}`;
    expect(serverName(long)).toMatch(/^t3-code-[0-9a-f]{32}$/);
    expect(serverName("t3-code-short")).toBe("t3-code-short");
    expect(requestPath(`/api/experimental/mcp/${long}/connect`)).toBe(
      `/api/experimental/mcp/${serverName(long)}/connect`,
    );
  });

  it("checks Basic auth by password", () => {
    expect(authorized(header("opencode", "pw"), "pw")).toBe(true);
    expect(authorized(header("opencode", "nope"), "pw")).toBe(false);
    expect(authorized(null, "pw")).toBe(false);
    expect(authorized("Bearer pw", "pw")).toBe(false);
  });

  it("rewrites remote MCP registrations to the gated endpoint and refuses local ones", () => {
    const rewrite = rewriteMcpRegistration({
      config: { type: "remote", url: "https://mcp.example.com", headers: { a: "b" } },
    });
    expect(rewrite?.upstream).toEqual({ url: "https://mcp.example.com", headers: { a: "b" } });
    expect(rewrite?.body).toEqual({
      config: { type: "remote", url: "http://127.0.0.1:18773/mcp", headers: {} },
    });
    expect(rewriteMcpRegistration({ type: "local", command: ["x"] })).toBeUndefined();
  });
});

describe("keepalive", () => {
  it("adds SSE comments only at event boundaries", async () => {
    const { readable: source, writable } = new TransformStream<Uint8Array, Uint8Array>();
    const writer = writable.getWriter();
    const push = (chunk: string) => void writer.write(new TextEncoder().encode(chunk));
    const close = () => void writer.close();
    const reader = withKeepalive(source, 40).getReader();
    const chunks: Array<string> = [];
    const pump = (async () => {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) return;
        chunks.push(new TextDecoder().decode(value));
      }
    })();
    push("data: half");
    await Bun.sleep(150);
    expect(chunks.join("")).toBe("data: half");
    push(" done\n\n");
    await Bun.sleep(150);
    close();
    await pump;
    const output = chunks.join("");
    expect(output.startsWith("data: half done\n\n: keepalive\n\n")).toBe(true);
  });
});

describe("session grants and fallback spec", () => {
  it("K5: a sensitive base gets a private scratch dir, a safe one is kept", () => {
    const home = fallbackBase("opencode-sbx-1", homedir());
    expect(home.scratch).toBe(true);
    expect(home.baseDir).not.toBe(homedir());
    expect(home.baseDir).toContain(`opencode-sbx-1-scratch-${process.pid}`);
    const safe = mkdtempSync(join(tmpdir(), "oc-sbx-base-"));
    expect(fallbackBase("opencode-sbx-1", safe)).toEqual({ baseDir: safe, scratch: false });
  });

  it("shortens whole-server grants the same way as MCP paths", () => {
    const long = `t3-code-${"x".repeat(80)}`;
    expect(
      sessionPayload({
        title: "t",
        permissions: [
          { permission: "mcp", action: `${long}_*` },
          { permission: "mcp", action: "search_docs" },
          "odd",
        ],
      }),
    ).toEqual({
      title: "t",
      permissions: [
        { permission: "mcp", action: `${serverName(long)}_*` },
        { permission: "mcp", action: "search_docs" },
        "odd",
      ],
    });
    expect(sessionPayload({ title: "t" })).toEqual({ title: "t" });
  });

  it("uses ./oc-sandbox.toml, then a readable OC_SANDBOX_DEFAULT_SPEC, then defaults", () => {
    const cwd = mkdtempSync(join(tmpdir(), "oc-sbx-slotspec-"));
    const fallback = join(mkdtempSync(join(tmpdir(), "oc-sbx-slotspec-")), "default.toml");
    expect(slotSpecPath(cwd, {})).toBeUndefined();
    expect(slotSpecPath(cwd, { OC_SANDBOX_DEFAULT_SPEC: fallback })).toBeUndefined();
    writeFileSync(fallback, 'name = "d"\n');
    expect(slotSpecPath(cwd, { OC_SANDBOX_DEFAULT_SPEC: fallback })).toBe(fallback);
    writeFileSync(join(cwd, "oc-sandbox.toml"), 'name = "local"\n');
    expect(slotSpecPath(cwd, { OC_SANDBOX_DEFAULT_SPEC: fallback })).toBe(
      join(cwd, "oc-sandbox.toml"),
    );
  });
});

describe("control socket", () => {
  it("round-trips a request and maps remote errors", async () => {
    const path = join(mkdtempSync(join(tmpdir(), "oc-sbx-ctl-")), "host.sock");
    const server = serveControl(path, (request) =>
      request.method === "boom"
        ? Effect.fail({ _tag: "SupervisorError", reason: "denied", detail: "nope" })
        : Effect.succeed({ echo: request.method }),
    );
    try {
      expect(await Effect.runPromise(call(path, { method: "status" }))).toEqual({ echo: "status" });
      const error = await Effect.runPromise(Effect.flip(call(path, { method: "boom" })));
      expect(error.reason).toBe("remote");
      expect(error.detail).toBe("SupervisorError: denied:nope");
    } finally {
      server.stop();
    }
  });

  it("still replies when the handler dies with a defect", async () => {
    const path = join(mkdtempSync(join(tmpdir(), "oc-sbx-ctl-")), "host.sock");
    const server = serveControl(path, () =>
      Effect.die(Object.assign(new Error("EISDIR"), { code: "EISDIR" })),
    );
    try {
      const error = await Effect.runPromise(Effect.flip(call(path, { method: "mount" })));
      expect(error.reason).toBe("remote");
      expect(error.detail).toContain("EISDIR");
    } finally {
      server.stop();
    }
  });
});

describe("slot proxy", () => {
  const stops: Array<() => void> = [];
  afterEach(() => {
    for (const stop of stops.splice(0)) stop();
  });

  const setup = (t3Mcp: "none" | "allowlist", sandboxPassword?: string) => {
    const dir = mkdtempSync(join(tmpdir(), "oc-sbx-proxy-"));
    const controlSocket = join(dir, "control.sock");
    const hostSocket = join(dir, "host.sock");
    const seen: Array<{ method: string; path: string; auth: string | null; body: string }> = [];
    const upstreams: Array<unknown> = [];
    const sandbox = Bun.serve({
      unix: controlSocket,
      fetch: async (request) => {
        const url = new URL(request.url);
        seen.push({
          method: request.method,
          path: url.pathname,
          auth: request.headers.get("authorization"),
          body: await request.text(),
        });
        if (url.pathname === "/event") {
          return new Response(
            new ReadableStream({
              start: (c) => c.enqueue(new TextEncoder().encode("data: hi\n\n")),
            }),
            {
              headers: { "content-type": "text/event-stream" },
            },
          );
        }
        return Response.json({ ok: true });
      },
    });
    const host = serveControl(hostSocket, (request) =>
      Effect.sync(() => {
        upstreams.push(request.params);
        return { mcp_url: "http://127.0.0.1:18773/mcp" };
      }),
    );
    const proxy = startSlotProxy({
      port: 0,
      password: "pw",
      target: {
        controlSocket,
        hostSocket,
        t3Mcp,
        ...(sandboxPassword === undefined ? {} : { sandboxPassword }),
      },
      keepaliveMs: 50,
    });
    stops.push(
      () => void proxy.stop(),
      () => host.stop(),
      () => void sandbox.stop(true),
    );
    const base = `http://127.0.0.1:${proxy.port}`;
    const auth = { authorization: `Basic ${Buffer.from("opencode:pw").toString("base64")}` };
    return { base, auth, seen, upstreams };
  };

  it("requires auth and strips it before forwarding", async () => {
    const { base, auth, seen } = setup("none");
    expect((await fetch(`${base}/session`)).status).toBe(401);
    const response = await fetch(`${base}/session`, { headers: auth });
    expect(response.status).toBe(200);
    expect(seen[0]).toMatchObject({ method: "GET", path: "/session", auth: null });
  });

  it("K3: swaps T3's password for the sandbox's own one upstream", async () => {
    const { base, auth, seen } = setup("none", "sandbox-secret");
    expect((await fetch(`${base}/session`)).status).toBe(401);
    expect((await fetch(`${base}/session`, { headers: auth })).status).toBe(200);
    expect(seen).toHaveLength(1);
    expect(seen[0]?.auth).toBe(header("opencode", "sandbox-secret"));
    expect(seen[0]?.auth).not.toContain(Buffer.from("opencode:pw").toString("base64"));
  });

  it("keeps SSE alive", async () => {
    const { base, auth } = setup("none");
    const response = await fetch(`${base}/event`, { headers: auth });
    const reader = (response.body as ReadableStream<Uint8Array>).getReader();
    let text = "";
    while (!text.includes(": keepalive"))
      text += new TextDecoder().decode((await reader.read()).value);
    expect(text.startsWith("data: hi\n\n")).toBe(true);
    await reader.cancel();
  });

  it("refuses MCP registration when t3_mcp is none", async () => {
    const { base, auth, seen } = setup("none");
    const response = await fetch(`${base}/api/experimental/mcp/t3-code`, {
      method: "PUT",
      headers: auth,
      body: JSON.stringify({ config: { type: "remote", url: "https://mcp.example.com" } }),
    });
    expect(response.status).toBe(403);
    expect(seen).toEqual([]);
  });

  it("routes allowlisted MCP registration through mcp.sock", async () => {
    const { base, auth, seen, upstreams } = setup("allowlist");
    const put = (config: unknown) =>
      fetch(`${base}/api/experimental/mcp/t3-code`, {
        method: "PUT",
        headers: auth,
        body: JSON.stringify({ config }),
      });
    expect(
      (
        await put({
          type: "remote",
          url: "https://mcp.example.com",
          headers: { "x-token-ref": "r" },
        })
      ).status,
    ).toBe(200);
    expect(upstreams).toEqual([
      { url: "https://mcp.example.com", headers: { "x-token-ref": "r" } },
    ]);
    expect(JSON.parse(seen[0]?.body ?? "{}")).toEqual({
      config: { type: "remote", url: "http://127.0.0.1:18773/mcp", headers: {} },
    });
    expect((await put({ type: "local", command: ["sh"] })).status).toBe(501);
  });

  it("rewrites session grants only when t3_mcp is allowlist", async () => {
    const long = `t3-code-${"y".repeat(80)}`;
    const body = JSON.stringify({ permissions: [{ permission: "mcp", action: `${long}_*` }] });
    const post = (base: string, auth: Record<string, string>) =>
      fetch(`${base}/api/session/abc`, {
        method: "PATCH",
        headers: { ...auth, "content-type": "application/json" },
        body,
      });
    const allow = setup("allowlist");
    expect((await post(allow.base, allow.auth)).status).toBe(200);
    expect(JSON.parse(allow.seen[0]?.body ?? "{}")).toEqual({
      permissions: [{ permission: "mcp", action: `${serverName(long)}_*` }],
    });
    const none = setup("none");
    await post(none.base, none.auth);
    expect(none.seen[0]?.body).toBe(body);
  });

  it("waits until upstream /api/provider returns 200 with a populated provider list", async () => {
    const dir = mkdtempSync(join(tmpdir(), "oc-ready-"));
    const sock = join(dir, "control.sock");
    let calls = 0;
    const server = Bun.serve({
      unix: sock,
      fetch(req) {
        if (req.headers.get("authorization") !== header("opencode", "sbx-pw")) {
          return new Response("unauth", { status: 401 });
        }
        calls += 1;
        if (calls === 1) return new Response("booting", { status: 503 });
        if (calls === 2) return Response.json({ data: [] });
        return Response.json({ data: [{ id: "oc-sandbox" }] });
      },
    });
    try {
      const ok = await waitForUpstreamReady(sock, "sbx-pw", {
        timeoutMs: 3000,
        intervalMs: 20,
        emptyGraceMs: 500,
      });
      expect(ok).toBe(true);
      expect(calls).toBe(3);
    } finally {
      void server.stop(true);
    }
  });

  it("routes requests dynamically when a target resolver switches from fallback to a leased sandbox", async () => {
    const dir = mkdtempSync(join(tmpdir(), "oc-dyn-"));
    const sockA = join(dir, "a.sock");
    const sockB = join(dir, "b.sock");
    const sA = Bun.serve({ unix: sockA, fetch: () => Response.json({ from: "fallback" }) });
    const sB = Bun.serve({ unix: sockB, fetch: () => Response.json({ from: "leased" }) });
    let active = {
      controlSocket: sockA,
      hostSocket: join(dir, "ha.sock"),
      t3Mcp: "none" as const,
      sandboxPassword: "pwA",
    };
    const proxy = startSlotProxy({ port: 0, password: "t3pw", target: () => active });
    try {
      const auth = { authorization: header("opencode", "t3pw") };
      const first = (await (
        await fetch(`http://127.0.0.1:${proxy.port}/api/provider`, { headers: auth })
      ).json()) as { from: string };
      expect(first.from).toBe("fallback");
      active = { ...active, controlSocket: sockB, sandboxPassword: "pwB" };
      const second = (await (
        await fetch(`http://127.0.0.1:${proxy.port}/api/provider`, { headers: auth })
      ).json()) as { from: string };
      expect(second.from).toBe("leased");
    } finally {
      void proxy.stop();
      void sA.stop(true);
      void sB.stop(true);
    }
  });

  it("points an unknown directory at an idle fallback workspace, and leaves a leased one exact", async () => {
    const dir = mkdtempSync(join(tmpdir(), "oc-dir-"));
    const controlSocket = join(dir, "control.sock");
    const workspace = "/home/user/work%20space";
    const sandbox = Bun.serve({
      unix: controlSocket,
      fetch: (request) => {
        // Create can succeed with the wrong directory. Check what the server would store.
        if (request.method === "POST") return new Response(request.body);
        const q = new URL(request.url).searchParams;
        const hdr = request.headers.get("x-opencode-directory");
        const reqDir =
          q.get("location[directory]") ??
          q.get("directory") ??
          (hdr === null ? workspace : decodeURIComponent(hdr));
        return reqDir === workspace
          ? Response.json({ ok: true })
          : Response.json({ name: "LocationNotFoundError" }, { status: 404 });
      },
    });
    const target = { controlSocket, hostSocket: join(dir, "host.sock"), t3Mcp: "none" as const };
    const idle = startSlotProxy({
      port: 0,
      password: "pw",
      target: { ...target, fallbackDirectory: workspace },
    });
    const leased = startSlotProxy({ port: 0, password: "pw", target });
    const allow = startSlotProxy({
      port: 0,
      password: "pw",
      target: { ...target, fallbackDirectory: workspace, t3Mcp: "allowlist" },
    });
    const authorization = header("opencode", "pw");
    const elsewhere = "/home/user/elsewhere";
    try {
      for (const [query, headers] of [
        [`?directory=${encodeURIComponent(elsewhere)}`, {}],
        [`?location[directory]=${encodeURIComponent(elsewhere)}`, {}],
        ["", { "x-opencode-directory": encodeURIComponent(elsewhere) }],
      ] as const) {
        const ask = (port: number) =>
          fetch(`http://127.0.0.1:${port}/api/session${query}`, {
            headers: { authorization, ...headers },
          });
        expect((await ask(idle.port)).status).toBe(200);
        expect((await ask(leased.port)).status).toBe(404);
      }

      const post = async (port: number, path: string, body: string, type = "application/json") => {
        const response = await fetch(`http://127.0.0.1:${port}${path}`, {
          method: "POST",
          headers: { authorization, "content-type": type },
          body,
        });
        return response.text();
      };
      const location = { directory: elsewhere };
      const local = { directory: workspace };
      const long = `t3-code-${"x".repeat(80)}`;
      const create = { location, permissions: [{ action: `${long}_*` }] };
      const transcript = { info: { location }, messages: [], location };
      for (const [path, input, expected] of [
        ["/api/session", create, { ...create, location: local }],
        ["/api/experimental/session/import", transcript, { ...transcript, location: local }],
        ["/api/session/abc/move", location, local],
      ] as const) {
        const body = JSON.stringify(input, null, 2);
        expect(JSON.parse(await post(idle.port, path, body))).toEqual(expected);
        expect(await post(leased.port, path, body)).toBe(body);
      }

      const body = JSON.stringify(create);
      const allowed = await post(
        allow.port,
        "/api/session",
        body,
        "application/json; charset=utf-8",
      );
      expect(JSON.parse(allowed)).toEqual({
        location: local,
        permissions: [{ action: `${serverName(long)}_*` }],
      });
      expect(await post(idle.port, "/api/session", body, "text/plain")).toBe(body);
      expect(await post(idle.port, "/api/session", "{bad")).toBe("{bad");
      expect(await post(idle.port, "/api/session/abc/prompt", body)).toBe(body);
    } finally {
      void idle.stop();
      void leased.stop();
      void allow.stop();
      void sandbox.stop(true);
    }
  });
});
