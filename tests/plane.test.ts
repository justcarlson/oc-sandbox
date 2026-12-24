import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "@effect/vitest";
import { Effect, Schema } from "effect";

import {
  PolicyStore,
  deniedCalls,
  egressHandshake,
  filterToolsResult,
  llmDecision,
  parseConnect,
  startPlane,
} from "../src/socket-plane";
import { type CapabilityPolicy, SandboxSpec } from "../src/spec";
import { policyFromSpec } from "../src/supervisor";

const policy: CapabilityPolicy = {
  models: ["claude-sonnet"],
  llm_paths: ["/v1/messages", "/v1/models"],
  egress_domains: ["*.example.com"],
  mcp_tools: ["search_*", "read_doc"],
  ports_in: [],
  ports_out: [],
};

const text = (bytes: Uint8Array) => new TextDecoder().decode(bytes);

it("starts with no capabilities and filters forbidden tools and ports from explicit policy", () => {
  const decode = Schema.decodeUnknownSync(SandboxSpec);
  const defaults = decode({ name: "default" });
  expect(defaults.env).toEqual({});
  expect(policyFromSpec(defaults)).toEqual({
    models: [],
    llm_paths: [],
    egress_domains: [],
    mcp_tools: [],
    ports_in: [],
    ports_out: [],
  } satisfies CapabilityPolicy);
  const explicit = decode({
    name: "explicit",
    mcp: { tools: ["read_doc", "delegate_task"] },
    ports: { outbound: [3000, 22] },
  });
  expect(policyFromSpec(explicit)).toMatchObject({ mcp_tools: ["read_doc"], ports_out: [3000] });
});

describe("MCP filter", () => {
  it("rejects malformed RPC batches before routing any messages", async () => {
    const dir = mkdtempSync(join(tmpdir(), "oc-mcp-"));
    const plane = Effect.runSync(
      startPlane({ sockDir: dir, guestDir: dir, policy: new PolicyStore(policy) }),
    );
    try {
      const post = (body: unknown) =>
        fetch("http://localhost/mcp", {
          unix: join(dir, "mcp.sock"),
          method: "POST",
          body: JSON.stringify(body),
        });
      const list = { jsonrpc: "2.0", id: 1, method: "tools/list" };
      for (const invalid of [null, [], [list, null], { method: 1 }]) {
        const response = await post(invalid);
        expect(response.status).toBe(400);
        expect(await response.json()).toMatchObject({ error: { code: -32600 } });
      }
      expect((await post(list)).status).toBe(503); // Valid, but no upstream configured.
      const denied = await post([
        { ...list, method: "tools/call", params: { name: "write_file" } },
      ]);
      expect(await denied.json()).toMatchObject([{ id: 1, error: { code: -32601 } }]);
    } finally {
      plane.stop();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("drops tools that are not allowlisted or are hard-blocked from tools/list", () => {
    const message = {
      jsonrpc: "2.0",
      id: 1,
      result: {
        tools: [
          { name: "search_docs" },
          { name: "read_doc" },
          { name: "write_file" },
          { name: "search_delegate_task" },
        ],
      },
    };
    const filtered = filterToolsResult(message, [
      ...policy.mcp_tools,
      "search_delegate_task",
    ]) as typeof message;
    expect(filtered.result.tools.map((t) => t.name)).toEqual(["search_docs", "read_doc"]);
  });

  it("finds denied tools/call messages in a batch", () => {
    const batch = [
      { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "search_docs" } },
      { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "delegate_task" } },
      { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "write_file" } },
      { jsonrpc: "2.0", id: 4, method: "tools/list" },
    ];
    expect(deniedCalls(batch, policy.mcp_tools).map((m) => m.id)).toEqual([2, 3]);
  });

  it("passes non-list messages through", () => {
    expect(filterToolsResult({ id: 1, result: { content: [] } }, [])).toEqual({
      id: 1,
      result: { content: [] },
    });
  });
});

describe("LLM gate", () => {
  it("allows only listed paths and models", () => {
    expect(llmDecision(policy, "POST", "/v1/messages", { model: "claude-sonnet" })).toEqual({
      ok: true,
    });
    expect(llmDecision(policy, "GET", "/v1/models", undefined)).toEqual({ ok: true });
    expect(llmDecision(policy, "POST", "/v1/files", { model: "claude-sonnet" })).toMatchObject({
      status: 404,
    });
    expect(llmDecision(policy, "POST", "/v1/messages", { model: "other" })).toMatchObject({
      status: 403,
    });
    expect(llmDecision(policy, "POST", "/v1/messages", {})).toMatchObject({ status: 400 });
  });
});

describe("egress CONNECT", () => {
  it("parses CONNECT and keeps trailing bytes", () => {
    const parsed = parseConnect(
      new TextEncoder().encode("CONNECT api.example.com:443 HTTP/1.1\r\nHost: x\r\n\r\nHELLO"),
    );
    expect(parsed?.host).toBe("api.example.com");
    expect(parsed?.port).toBe(443);
    expect(text(parsed?.rest ?? new Uint8Array())).toBe("HELLO");
    expect(parseConnect(new TextEncoder().encode("GET / HTTP/1.1\r\n\r\n"))).toBeUndefined();
    expect(
      parseConnect(new TextEncoder().encode("CONNECT a.example.com:99999 HTTP/1.1\r\n\r\n")),
    ).toBeUndefined();
  });

  it("dials the checked address, and denies with a reason header", async () => {
    const denied: Array<string> = [];
    const handshake = egressHandshake(
      new PolicyStore(policy),
      async (host) => (host === "api.example.com" ? ["93.184.216.34"] : ["10.0.0.1"]),
      (reason) => denied.push(reason),
    );
    const ok = await handshake(
      new TextEncoder().encode("CONNECT api.example.com:443 HTTP/1.1\r\n\r\n"),
    );
    expect(ok.target).toEqual({ hostname: "93.184.216.34", port: 443 });
    expect(text(ok.reply)).toContain("200");
    const internal = await handshake(
      new TextEncoder().encode("CONNECT intranet.example.com:443 HTTP/1.1\r\n\r\n"),
    );
    expect(text(internal.reply)).toContain("X-OC-Sandbox-Reason: private_address");
    const bad = await handshake(new TextEncoder().encode("GET / HTTP/1.1\r\n\r\n"));
    expect(text(bad.reply)).toContain("405");
    expect(denied).toEqual(["private_address", "bad_request"]);
  });

  it("applies policy updates at once", async () => {
    const store = new PolicyStore(policy);
    const handshake = egressHandshake(store, async () => ["93.184.216.34"]);
    const request = new TextEncoder().encode("CONNECT pkg.dev.test:443 HTTP/1.1\r\n\r\n");
    expect(text((await handshake(request)).reply)).toContain("403");
    store.update((p) => ({ ...p, egress_domains: [...p.egress_domains, "pkg.dev.test"] }));
    expect(text((await handshake(request)).reply)).toContain("200");
  });
});
