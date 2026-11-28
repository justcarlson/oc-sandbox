import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { userInfo } from "node:os";
import { join } from "node:path";

import { isDeniedEnv } from "../security";
import type { SandboxSpec } from "../spec";
import type { SandboxPaths } from "../util";

/** Paths as seen inside every sandbox. */
export const GUEST = {
  sockDir: "/run/oc-sandbox/sock",
  guestDir: "/run/oc-sandbox/guest",
  bin: "/run/oc-sandbox/bin",
  guestBinary: "/run/oc-sandbox/bin/oc-sandbox-guest",
  opencode: "/run/oc-sandbox/bin/opencode",
  config: "/run/oc-sandbox/opencode.json",
  live: "/mnt/live",
  out: "/out",
} as const;

export type RunnerInput = {
  readonly id: string;
  readonly spec: SandboxSpec;
  readonly paths: SandboxPaths;
  /** The host path the workspace appears at inside the sandbox (W). */
  readonly workspaceTarget: string;
  /** The directory mounted at W: the airlock copy, or W itself when the airlock is off. */
  readonly workspaceSource: string;
  /** Host `.git/objects`, mounted read-only so alternates resolve. */
  readonly hostObjects?: string;
  readonly guestBinary?: string;
  readonly opencodeBinary?: string;
  /** Command to run; defaults to the spec command. */
  readonly command?: ReadonlyArray<string>;
  readonly home: string;
  readonly uid: number;
  readonly gid: number;
};

/** Environment for the sandbox: proxies to the guest relays plus filtered spec env. */
export const sandboxEnv = (input: RunnerInput): Record<string, string> => {
  const env: Record<string, string> = {
    HOME: input.home,
    USER: userInfo().username,
    PATH: `${GUEST.bin}:${GUEST.live}/bin:/usr/local/bin:/usr/bin:/bin`,
    LANG: "C.UTF-8",
    TERM: process.env["TERM"] ?? "xterm-256color",
    TMPDIR: "/tmp",
    OPENCODE_CONFIG: GUEST.config,
    HTTPS_PROXY: "http://127.0.0.1:18128",
    HTTP_PROXY: "http://127.0.0.1:18128",
    https_proxy: "http://127.0.0.1:18128",
    http_proxy: "http://127.0.0.1:18128",
    NO_PROXY: "127.0.0.1,localhost",
    no_proxy: "127.0.0.1,localhost",
    OC_SANDBOX_ID: input.id,
  };
  for (const [name, value] of Object.entries(input.spec.env)) {
    if (!isDeniedEnv(name) && /^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) env[name] = value;
  }
  return env;
};

/** The OpenCode config the sandbox sees: models through llm.sock, MCP through mcp.sock. */
export const opencodeConfig = (spec: SandboxSpec) => {
  const config: Record<string, unknown> = {
    $schema: "https://opencode.ai/config.json",
    autoupdate: false,
    share: "disabled",
  };
  if (spec.llm !== undefined) {
    config["provider"] = {
      "oc-sandbox": {
        npm: "@ai-sdk/openai-compatible",
        name: "oc-sandbox",
        options: { baseURL: "http://127.0.0.1:18080/v1", apiKey: "sandbox" },
        models: Object.fromEntries(spec.llm.models.map((model) => [model, { name: model }])),
      },
    };
    const first = spec.llm.models[0];
    if (first !== undefined) config["model"] = `oc-sandbox/${first}`;
  }
  if (spec.mcp !== undefined) {
    config["mcp"] = {
      "oc-sandbox": { type: "remote", url: "http://127.0.0.1:18773/mcp", enabled: true },
    };
  }
  return config;
};

/** Write the per-sandbox files the runner binds in: opencode.json and minimal passwd/group. */
export const prepareRuntime = (input: RunnerInput) => {
  const { paths } = input;
  for (const dir of [
    paths.root,
    paths.sockDir,
    paths.guestDir,
    paths.live,
    join(paths.live, "bin"),
    paths.out,
    join(paths.root, "etc"),
  ]) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  const user = userInfo().username;
  writeFileSync(paths.config, `${JSON.stringify(opencodeConfig(input.spec), null, 2)}\n`, {
    mode: 0o644,
  });
  writeFileSync(
    join(paths.root, "etc", "passwd"),
    `root:x:0:0:root:/root:/bin/sh\n${user}:x:${input.uid}:${input.gid}:oc-sandbox:${input.home}:/bin/sh\nnobody:x:65534:65534:nobody:/:/usr/bin/nologin\n`,
    { mode: 0o644 },
  );
  writeFileSync(
    join(paths.root, "etc", "group"),
    `root:x:0:\n${user}:x:${input.gid}:\nnobody:x:65534:\n`,
    {
      mode: 0o644,
    },
  );
  writeFileSync(join(paths.root, "etc", "hosts"), "127.0.0.1 localhost\n::1 localhost\n", {
    mode: 0o644,
  });
  writeFileSync(join(paths.root, "etc", "resolv.conf"), "# no network: use HTTPS_PROXY\n", {
    mode: 0o644,
  });
};

export const guestPrefix = (input: RunnerInput): ReadonlyArray<string> =>
  input.guestBinary !== undefined && existsSync(input.guestBinary)
    ? [GUEST.guestBinary, "--sock-dir", GUEST.sockDir, "--guest-dir", GUEST.guestDir, "--"]
    : [];
