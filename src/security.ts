import { lookup } from "node:dns/promises";
import { realpathSync } from "node:fs";
import { isIP } from "node:net";
import { homedir } from "node:os";
import { isAbsolute, normalize, resolve, sep } from "node:path";

import { Effect, Schema } from "effect";

/**
 * Host paths that no sandbox may mount or read, relative to `$HOME`.
 * A trailing `*` matches any suffix in the last segment.
 */
export const SENSITIVE_PATHS: ReadonlyArray<string> = [
  "~/.ssh",
  "~/.gnupg",
  "~/.local/share/keyrings",
  "~/.claude",
  "~/.claude.json",
  "~/.codex",
  "~/.pi/agent/auth.json",
  "~/.t3/userdata/secrets",
  "~/.t3/userdata/clerk",
  "~/.t3/userdata/statev2.sqlite*",
  "~/.config/cliproxyapi",
  "~/.config/executor",
  "~/.config/opencode",
  "~/.config/1Password",
  "~/.config/op",
  "~/.config/gcloud",
  "~/.config/cloudflare",
  "~/.config/telemetry",
  "~/.config/cua-driver",
  "~/.cache/cua-driver",
  "~/.config/gws-*",
  "~/.config/gh",
  "~/.aws",
  "~/.azure",
  "~/.kube",
  "~/.docker/config.json",
  "~/.netrc",
  "~/.npmrc",
  "~/.git-credentials",
  "~/.password-store",
  "~/.mozilla",
  "~/.config/google-chrome",
  "~/.config/chromium",
];

/** Extra sensitive paths from `OC_SANDBOX_DENY_PATHS` (colon-separated, `~/` allowed). */
export const extraSensitivePaths = (env: NodeJS.ProcessEnv = process.env): ReadonlyArray<string> =>
  (env["OC_SANDBOX_DENY_PATHS"] ?? "").split(":").filter((entry) => entry !== "");

/** Host ports a sandbox may never reach: SSH, T3 Code, the host OpenCode, Proxmox. */
export const SENSITIVE_PORTS: ReadonlyArray<number> = [22, 3773, 4096, 8006];

/** MCP tools that would let an agent escape its sandbox. A trailing `*` is a prefix match. */
export const BLOCKED_MCP_TOOLS: ReadonlyArray<string> = [
  "delegate_task",
  "t3_thread_*",
  "create_threads",
  "schedule_task",
  "t3_environment_*",
  "request_secret",
  "preview_*",
  "device_*",
  "pull_request_merge",
];

const expandHome = (pattern: string, home: string) =>
  pattern === "~" ? home : pattern.startsWith("~/") ? `${home}/${pattern.slice(2)}` : pattern;

const realOrSelf = (path: string) => {
  // Resolve symlinks where the path exists, so a link to ~/.ssh is caught too.
  let current = path;
  const tail: Array<string> = [];
  for (;;) {
    try {
      const real = realpathSync(current);
      return tail.length === 0 ? real : `${real}/${tail.toReversed().join("/")}`;
    } catch {
      const parent = resolve(current, "..");
      if (parent === current) return path;
      tail.push(current.slice(parent.length + 1));
      current = parent;
    }
  }
};

const matchesPattern = (path: string, pattern: string) => {
  if (pattern.endsWith("*")) return path.startsWith(pattern.slice(0, -1));
  return path === pattern || path.startsWith(pattern + sep);
};

/** True when a host path is, or is inside, a sensitive path, after symlink resolution. */
export const isSensitivePath = (
  path: string,
  options: { readonly home?: string; readonly extra?: ReadonlyArray<string> } = {},
): boolean => {
  const home = options.home ?? homedir();
  const absolute = normalize(isAbsolute(path) ? path : resolve(path));
  const candidates = new Set([absolute, realOrSelf(absolute)]);
  const patterns = [...SENSITIVE_PATHS, ...extraSensitivePaths(), ...(options.extra ?? [])].map(
    (p) => expandHome(p, home),
  );
  for (const candidate of candidates) {
    for (const pattern of patterns) {
      if (matchesPattern(candidate, pattern)) return true;
      // Mounting a parent would expose the sensitive child.
      const base = pattern.endsWith("*") ? pattern.slice(0, pattern.lastIndexOf("/")) : pattern;
      if (base.startsWith(candidate + sep) || candidate === "/" || candidate === home) return true;
    }
  }
  return false;
};

export const isSensitivePort = (port: number) => SENSITIVE_PORTS.includes(port);

const toolMatches = (name: string, pattern: string) =>
  pattern.endsWith("*") ? name.startsWith(pattern.slice(0, -1)) : name === pattern;

/** MCP tool names can arrive namespaced (`t3-code_delegate_task`); check every suffix. */
export const isBlockedMcpTool = (name: string): boolean => {
  const parts = name.split(/[_.:/]/);
  const tails = [name];
  for (let i = 1; i < parts.length; i++) tails.push(parts.slice(i).join("_"));
  const slashTail = name.includes("/") ? name.slice(name.lastIndexOf("/") + 1) : name;
  tails.push(slashTail);
  return tails.some((tail) => BLOCKED_MCP_TOOLS.some((pattern) => toolMatches(tail, pattern)));
};

/** Default deny: a tool passes only when it is allowlisted and not hard-blocked. */
export const isMcpToolAllowed = (name: string, allowlist: ReadonlyArray<string>) =>
  !isBlockedMcpTool(name) && allowlist.some((pattern) => toolMatches(name, pattern));

// ---------------------------------------------------------------------------
// IP and CIDR guard

type Cidr = { readonly family: 4 | 6; readonly base: bigint; readonly bits: number };

const ipv4ToBigInt = (ip: string): bigint =>
  ip.split(".").reduce((acc, octet) => (acc << 8n) | BigInt(Number(octet)), 0n);

const ipv6ToBigInt = (input: string): bigint => {
  let ip = input.toLowerCase();
  const zone = ip.indexOf("%");
  if (zone !== -1) ip = ip.slice(0, zone);
  // Embedded IPv4 tail (::ffff:1.2.3.4).
  const lastColon = ip.lastIndexOf(":");
  const tail = ip.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = ipv4ToBigInt(tail);
    ip = `${ip.slice(0, lastColon + 1)}${(v4 >> 16n).toString(16)}:${(v4 & 0xffffn).toString(16)}`;
  }
  const [head = "", rest] = ip.split("::");
  const headParts = head === "" ? [] : head.split(":");
  const restParts = rest === undefined || rest === "" ? [] : rest.split(":");
  const fill = rest === undefined ? 0 : 8 - headParts.length - restParts.length;
  const groups = [...headParts, ...Array.from({ length: fill }, () => "0"), ...restParts];
  return groups.reduce(
    (acc, group) => (acc << 16n) | BigInt(Number.parseInt(group || "0", 16)),
    0n,
  );
};

const cidr = (text: string): Cidr => {
  const [address = "", bitsText = ""] = text.split("/");
  const family = isIP(address) === 6 ? 6 : 4;
  return {
    family,
    base: family === 4 ? ipv4ToBigInt(address) : ipv6ToBigInt(address),
    bits: Number(bitsText),
  };
};

/** Networks the egress proxy never connects to, checked after host DNS resolution. */
export const BLOCKED_CIDRS: ReadonlyArray<string> = [
  "0.0.0.0/8",
  "127.0.0.0/8",
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "169.254.0.0/16",
  "100.64.0.0/10",
  "192.0.0.0/24",
  "198.18.0.0/15",
  "224.0.0.0/4",
  "240.0.0.0/4",
  "::/128",
  "::1/128",
  "fe80::/10",
  "fc00::/7",
  "ff00::/8",
  "64:ff9b::/96",
];

const parsedBlocked = BLOCKED_CIDRS.map(cidr);

const inCidr = (value: bigint, family: 4 | 6, range: Cidr) => {
  if (family !== range.family) return false;
  const width = family === 4 ? 32 : 128;
  const shift = BigInt(width - range.bits);
  return value >> shift === range.base >> shift;
};

/** True for loopback, RFC 1918, link-local, CGNAT, ULA, multicast and unparseable addresses. */
export const isBlockedAddress = (ip: string): boolean => {
  const family = isIP(ip);
  if (family === 0) return true;
  if (family === 4) {
    const value = ipv4ToBigInt(ip);
    return parsedBlocked.some((range) => inCidr(value, 4, range));
  }
  const value = ipv6ToBigInt(ip);
  // IPv4-mapped (::ffff:0:0/96) and IPv4-compatible addresses: check the IPv4 part.
  if (value >> 32n === 0xffffn || (value >> 32n === 0n && value > 1n)) {
    return isBlockedAddress([24n, 16n, 8n, 0n].map((s) => String((value >> s) & 0xffn)).join("."));
  }
  return parsedBlocked.some((range) => inCidr(value, 6, range));
};

export class EgressDenied extends Schema.TaggedError<EgressDenied>()("EgressDenied", {
  reason: Schema.Literals(["domain_not_allowed", "private_address", "dns_failed", "port_denied"]),
}) {}

const domainAllowed = (host: string, allowlist: ReadonlyArray<string>) => {
  const name = host.toLowerCase().replace(/\.$/, "");
  return allowlist.some((entry) => {
    const pattern = entry.toLowerCase();
    if (pattern.startsWith("*.")) return name.endsWith(pattern.slice(1));
    return name === pattern;
  });
};

export type Resolver = (host: string) => Promise<ReadonlyArray<string>>;

export const systemResolver: Resolver = async (host) =>
  (await lookup(host, { all: true, verbatim: true })).map((entry) => entry.address);

/**
 * Check a CONNECT target against the domain allowlist, then resolve it on the host
 * and reject it if any address is private. Returns the address to dial, so the proxy
 * connects to the address it checked (no DNS rebinding window).
 */
export const checkEgress = (
  host: string,
  port: number,
  allowlist: ReadonlyArray<string>,
  resolver: Resolver = systemResolver,
) =>
  Effect.gen(function* () {
    if (isSensitivePort(port)) return yield* new EgressDenied({ reason: "port_denied" });
    const literal = isIP(host.replace(/^\[|\]$/g, "")) !== 0;
    if (literal || !domainAllowed(host, allowlist)) {
      return yield* new EgressDenied({ reason: "domain_not_allowed" });
    }
    const addresses = yield* Effect.tryPromise({
      try: () => resolver(host),
      catch: () => new EgressDenied({ reason: "dns_failed" }),
    });
    if (addresses.length === 0) return yield* new EgressDenied({ reason: "dns_failed" });
    if (addresses.some(isBlockedAddress)) {
      return yield* new EgressDenied({ reason: "private_address" });
    }
    return addresses[0] ?? "";
  });

/** Environment variables never passed into a sandbox. */
export const DENIED_ENV: ReadonlyArray<RegExp> = [
  /^ANTHROPIC_/,
  /^OPENAI_/,
  /^CLAUDE_CODE_/,
  /^AWS_/,
  /^GH_TOKEN$/,
  /^GITHUB_TOKEN$/,
  /^SSH_AUTH_SOCK$/,
  /^GPG_AGENT_INFO$/,
  /(PASSWORD|SECRET|TOKEN|API_KEY|APIKEY|CREDENTIAL)/i,
];

export const isDeniedEnv = (name: string) => DENIED_ENV.some((pattern) => pattern.test(name));
