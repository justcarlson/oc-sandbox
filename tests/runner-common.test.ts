// What every runner puts inside the sandbox: OpenCode v2 config and the sandbox-only env.
import { describe, expect, it } from "@effect/vitest";
import { Schema } from "effect";

import { opencodeConfig, sandboxEnv, type RunnerInput } from "../src/runners/common";
import { SandboxSpec } from "../src/spec";
import { sandboxPaths } from "../src/util";

const spec = (fields: Record<string, unknown> = {}) =>
  Schema.decodeUnknownSync(SandboxSpec)({
    name: "unit",
    llm: { upstream: "https://llm.example.com/v1", models: ["qwen3.8-flash-next-abliterated"] },
    ...fields,
  });

const inputFor = (fields: Record<string, unknown> = {}, extra: Partial<RunnerInput> = {}) =>
  ({
    id: "unit-1",
    spec: spec(fields),
    paths: sandboxPaths("unit-1"),
    workspaceTarget: "/home/user/app",
    workspaceSource: "/state/workspaces/unit-1",
    home: "/home/user",
    uid: 1000,
    gid: 1000,
    ...extra,
  }) satisfies RunnerInput;

const webPermissions = [
  { action: "websearch", resource: "*", effect: "deny" },
  { action: "webfetch", resource: "*", effect: "deny" },
];

const webPolicies = [
  { action: "websearch.use", resource: "*", effect: "deny" },
  { action: "tool.use", resource: "webfetch:*", effect: "deny" },
];

describe("opencode config (v2)", () => {
  it("K4: lists only the sandbox provider, through the local gate", () => {
    const config = opencodeConfig(spec());
    expect(config["providers"]).toEqual({
      "oc-sandbox": {
        package: "@opencode/ai/providers/openai-compatible",
        name: "oc-sandbox",
        settings: { baseURL: "http://127.0.0.1:18080/v1", apiKey: "sandbox" },
        models: { "qwen3.8-flash-next-abliterated": { name: "qwen3.8-flash-next-abliterated" } },
      },
    });
    expect(config["policies"]).toEqual([
      { action: "provider.use", resource: "*", effect: "deny" },
      { action: "provider.use", resource: "oc-sandbox", effect: "allow" },
      ...webPolicies,
    ]);
    expect(config["model"]).toBe("oc-sandbox/qwen3.8-flash-next-abliterated");
    // The v1 key must be gone: v2 ignores or rejects it.
    expect(config).not.toHaveProperty("provider");
  });

  it("K4: turns off built-in websearch and webfetch with an llm", () => {
    const config = opencodeConfig(spec());
    expect(config["websearch"]).toBe(false);
    expect(config["permissions"]).toEqual(webPermissions);
    expect(config["policies"]).toEqual(expect.arrayContaining(webPolicies));
  });

  it("K4: turns off built-in websearch and webfetch without an llm", () => {
    const bare = Schema.decodeUnknownSync(SandboxSpec)({ name: "unit" });
    expect(bare.llm).toBeUndefined();
    const config = opencodeConfig(bare);
    expect(config["websearch"]).toBe(false);
    expect(config["permissions"]).toEqual(webPermissions);
    expect(config["policies"]).toEqual(webPolicies);
    expect(config).not.toHaveProperty("providers");
  });
});

describe("sandbox env", () => {
  it("K4: turns off free models, Claude Code and default plugins", () => {
    const env = sandboxEnv(inputFor());
    expect(env["OPENCODE_DISABLE_FREE_MODELS"]).toBe("1");
    expect(env["OPENCODE_DISABLE_CLAUDE_CODE"]).toBe("1");
    expect(env["OPENCODE_DISABLE_DEFAULT_PLUGINS"]).toBe("1");
  });

  it("K3: sets the sandbox password only from serverPassword", () => {
    const previous = process.env["OPENCODE_PASSWORD"];
    process.env["OPENCODE_PASSWORD"] = "host-password";
    try {
      expect(sandboxEnv(inputFor())["OPENCODE_PASSWORD"]).toBeUndefined();
      expect(
        sandboxEnv(inputFor({ env: { OPENCODE_PASSWORD: "from-spec" } }))["OPENCODE_PASSWORD"],
      ).toBeUndefined();
      expect(
        sandboxEnv(
          inputFor({ env: { OPENCODE_PASSWORD: "from-spec" } }, { serverPassword: "own" }),
        )["OPENCODE_PASSWORD"],
      ).toBe("own");
      expect(Object.values(sandboxEnv(inputFor({}, { serverPassword: "own" })))).not.toContain(
        "host-password",
      );
    } finally {
      if (previous === undefined) delete process.env["OPENCODE_PASSWORD"];
      else process.env["OPENCODE_PASSWORD"] = previous;
    }
  });
});
