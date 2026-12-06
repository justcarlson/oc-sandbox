import { mkdirSync, mkdtempSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "@effect/vitest";
import { Effect } from "effect";

import {
  checkEgress,
  isBlockedAddress,
  isBlockedMcpTool,
  isDeniedEnv,
  isMcpToolAllowed,
  isSensitivePath,
  isSensitivePort,
} from "../src/security";

const home = "/home/user";

const resolver = (map: Record<string, ReadonlyArray<string>>) => async (host: string) => {
  const found = map[host];
  if (found === undefined) throw new Error("NXDOMAIN");
  return found;
};

describe("sensitive paths", () => {
  it("denies credential stores and their children", () => {
    for (const path of [
      "/home/user/.ssh",
      "/home/user/.ssh/id_ed25519",
      "/home/user/.gnupg/private-keys-v1.d",
      "/home/user/.config/opencode/opencode.json",
      "/home/user/.t3/userdata/statev2.sqlite-wal",
      "/home/user/.config/gws-work/token.json",
      "/home/user/.aws/credentials",
      "/home/user/.config/telemetry",
      "/home/user/.config/telemetry/token.json",
      "/home/user/.config/cua-driver",
      "/home/user/.config/cua-driver/config.json",
      "/home/user/.cache/cua-driver",
      "/home/user/.cache/cua-driver/sessions/a/state.json",
    ]) {
      expect(isSensitivePath(path, { home }), path).toBe(true);
    }
  });

  it("denies a parent that would expose a sensitive path, the home dir and /", () => {
    expect(isSensitivePath("/home/user", { home })).toBe(true);
    expect(isSensitivePath("/home/user/.config", { home })).toBe(true);
    expect(isSensitivePath("/", { home })).toBe(true);
  });

  it("allows ordinary project paths", () => {
    expect(isSensitivePath("/home/user/projects/app", { home })).toBe(false);
    expect(isSensitivePath("/home/user/.sshfoo", { home })).toBe(false);
    expect(isSensitivePath("/srv/data", { home })).toBe(false);
  });

  it("resolves symlinks before matching", () => {
    const root = mkdtempSync(join(tmpdir(), "oc-sbx-sec-"));
    const fakeHome = join(root, "home");
    mkdirSync(join(fakeHome, ".ssh"), { recursive: true });
    const link = join(root, "innocent");
    symlinkSync(join(fakeHome, ".ssh"), link);
    expect(isSensitivePath(link, { home: fakeHome })).toBe(true);
  });

  it("takes extra paths from OC_SANDBOX_DENY_PATHS", () => {
    process.env["OC_SANDBOX_DENY_PATHS"] = "~/private:/srv/secret";
    try {
      expect(isSensitivePath("/home/user/private/x", { home })).toBe(true);
      expect(isSensitivePath("/srv/secret", { home })).toBe(true);
    } finally {
      delete process.env["OC_SANDBOX_DENY_PATHS"];
    }
  });
});

describe("ports, env and MCP tools", () => {
  it("denies sensitive ports", () => {
    expect([22, 3773, 4096, 8006].every(isSensitivePort)).toBe(true);
    expect(isSensitivePort(3000)).toBe(false);
  });

  it("denies secret-shaped env names", () => {
    for (const name of [
      "ANTHROPIC_API_KEY",
      "OPENAI_BASE_URL",
      "GH_TOKEN",
      "SSH_AUTH_SOCK",
      "DB_PASSWORD",
      "my_secret",
    ]) {
      expect(isDeniedEnv(name), name).toBe(true);
    }
    expect(isDeniedEnv("NODE_ENV")).toBe(false);
  });

  it("hard-blocks escape tools, even namespaced", () => {
    for (const name of [
      "delegate_task",
      "t3-code_delegate_task",
      "t3_thread_launch",
      "server/request_secret",
      "preview_open",
    ]) {
      expect(isBlockedMcpTool(name), name).toBe(true);
    }
    expect(isBlockedMcpTool("search_docs")).toBe(false);
  });

  it("allows only allowlisted, unblocked tools", () => {
    expect(isMcpToolAllowed("search_docs", ["search_*"])).toBe(true);
    expect(isMcpToolAllowed("read_file", ["search_*"])).toBe(false);
    expect(isMcpToolAllowed("delegate_task", ["*"])).toBe(false);
  });
});

describe("egress", () => {
  it("blocks private, loopback, link-local, CGNAT, ULA and mapped addresses", () => {
    for (const ip of [
      "127.0.0.1",
      "10.1.2.3",
      "172.20.0.1",
      "192.168.1.1",
      "169.254.169.254",
      "100.100.100.100",
      "0.0.0.0",
      "::1",
      "fe80::1",
      "fd00::1",
      "::ffff:127.0.0.1",
      "::ffff:10.0.0.1",
      "64:ff9b::a00:1",
      "not-an-ip",
    ]) {
      expect(isBlockedAddress(ip), ip).toBe(true);
    }
  });

  it("allows public addresses", () => {
    for (const ip of ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "172.32.0.1"]) {
      expect(isBlockedAddress(ip), ip).toBe(false);
    }
  });

  it.effect("returns the checked address for an allowed domain", () =>
    Effect.gen(function* () {
      const address = yield* checkEgress(
        "api.example.com",
        443,
        ["*.example.com"],
        resolver({ "api.example.com": ["93.184.216.34"] }),
      );
      expect(address).toBe("93.184.216.34");
    }),
  );

  it.effect(
    "denies unlisted domains, IP literals, rebinding to private space and sensitive ports",
    () =>
      Effect.gen(function* () {
        const dns = resolver({
          "rebind.example.com": ["93.184.216.34", "10.0.0.5"],
          "ok.example.com": ["93.184.216.34"],
        });
        const reason = (host: string, port = 443) =>
          Effect.flip(checkEgress(host, port, ["*.example.com"], dns)).pipe(
            Effect.map((e) => e.reason),
          );
        expect(yield* reason("evil.test")).toBe("domain_not_allowed");
        expect(yield* reason("93.184.216.34")).toBe("domain_not_allowed");
        expect(yield* reason("[::1]")).toBe("domain_not_allowed");
        expect(yield* reason("rebind.example.com")).toBe("private_address");
        expect(yield* reason("missing.example.com")).toBe("dns_failed");
        expect(yield* reason("ok.example.com", 22)).toBe("port_denied");
      }),
  );
});
