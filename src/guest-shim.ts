#!/usr/bin/env bun
/**
 * oc-sandbox-guest: the TCP <-> Unix socket relay that runs inside a sandbox with no network.
 * Built with `bun build --compile` into one glibc binary. It has no dependencies beyond Bun so
 * it starts fast and can be bind-mounted read-only into any runner.
 *
 *   127.0.0.1:4096  <- control.sock   (inbound: the host reaches the sandbox OpenCode server)
 *   127.0.0.1:18080 -> llm.sock       (outbound: model API through the host LLM gate)
 *   127.0.0.1:18128 -> egress.sock    (outbound: HTTP CONNECT proxy with host DNS + IP guard)
 *   127.0.0.1:18773 -> mcp.sock       (outbound: default-deny MCP filter)
 *   port-in-<N>.sock / port-out-<N>.sock, opened and closed live over shim.sock
 *
 * The workload starts only after the host sends `start` over shim.sock, so the spec's mounts
 * and port tunnels exist before it runs.
 */
import { join } from "node:path";

import { type Listener, relay } from "./relay";
import { parseJsonRecord } from "./util";

export const GUEST_VERSION = "0.1.0";

export const FIXED_OUTBOUND: ReadonlyArray<{ readonly port: number; readonly socket: string }> = [
  { port: 18080, socket: "llm.sock" },
  { port: 18128, socket: "egress.sock" },
  { port: 18773, socket: "mcp.sock" },
];
export const CONTROL_PORT = 4096;

export type ShimCommand =
  | { readonly op: "open"; readonly dir: "in" | "out"; readonly port: number }
  | { readonly op: "close"; readonly dir: "in" | "out"; readonly port: number }
  | { readonly op: "ping" }
  | { readonly op: "start" };

const isDir = (value: unknown): value is "in" | "out" => value === "in" || value === "out";

/** Parse one control line into a command; `undefined` when it is not one. */
const parseCommand = (line: string): ShimCommand | undefined => {
  const raw = parseJsonRecord(line);
  if (raw === undefined) return undefined;
  const { op, dir, port } = raw;
  if (op === "ping" || op === "start") return { op };
  if ((op === "open" || op === "close") && isDir(dir) && typeof port === "number")
    return { op, dir, port };
  return undefined;
};

/** How long the guest waits for the host's `start` before it runs the workload anyway. */
export const START_TIMEOUT_MS = 60_000;

type Options = {
  readonly sockDir: string;
  readonly guestDir: string;
  readonly command: ReadonlyArray<string>;
};

const parseArgs = (argv: ReadonlyArray<string>): Options | "version" => {
  let sockDir = "/run/oc-sandbox/sock";
  let guestDir = "/run/oc-sandbox/guest";
  const split = argv.indexOf("--");
  const flags = split === -1 ? argv : argv.slice(0, split);
  if (flags.includes("--version")) return "version";
  for (let i = 0; i < flags.length; i++) {
    if (flags[i] === "--sock-dir") sockDir = flags[++i] ?? sockDir;
    else if (flags[i] === "--guest-dir") guestDir = flags[++i] ?? guestDir;
  }
  return { sockDir, guestDir, command: split === -1 ? [] : argv.slice(split + 1) };
};

const validPort = (port: unknown): port is number =>
  typeof port === "number" && Number.isInteger(port) && port > 0 && port < 65536;

/** Start every fixed relay and the live tunnel channel. Returns a stop function. */
export const startGuest = (options: Pick<Options, "sockDir" | "guestDir">) => {
  const listeners: Array<Listener> = [];
  for (const { port, socket } of FIXED_OUTBOUND) {
    listeners.push(
      relay({ hostname: "127.0.0.1", port }, () => ({ unix: join(options.sockDir, socket) })),
    );
  }
  listeners.push(
    relay(
      { unix: join(options.guestDir, "control.sock") },
      () => ({ hostname: "127.0.0.1", port: CONTROL_PORT }),
      {
        socketMode: 0o666,
      },
    ),
  );
  const tunnels = new Map<string, Listener>();
  const { promise: started, resolve: release } = Promise.withResolvers<void>();

  const apply = (command: ShimCommand): boolean => {
    if (command.op === "ping") return true;
    if (command.op === "start") {
      release();
      return true;
    }
    if (!validPort(command.port)) return false;
    const key = `${command.dir}:${command.port}`;
    if (command.op === "close") {
      tunnels.get(key)?.stop();
      return tunnels.delete(key);
    }
    if (tunnels.has(key)) return true;
    const tunnel =
      command.dir === "out"
        ? relay({ hostname: "127.0.0.1", port: command.port }, () => ({
            unix: join(options.sockDir, `port-out-${command.port}.sock`),
          }))
        : relay(
            { unix: join(options.guestDir, `port-in-${command.port}.sock`) },
            () => ({ hostname: "127.0.0.1", port: command.port }),
            { socketMode: 0o666 },
          );
    tunnels.set(key, tunnel);
    return true;
  };

  // The control channel: newline-delimited JSON commands from the host, one reply per line.
  let buffer = "";
  let channelOpen = true;
  const connect = (attempt: number): void => {
    if (!channelOpen) return;
    Bun.connect({
      unix: join(options.sockDir, "shim.sock"),
      socket: {
        data(socket, chunk) {
          buffer += new TextDecoder().decode(chunk);
          for (let newline = buffer.indexOf("\n"); newline !== -1; newline = buffer.indexOf("\n")) {
            const line = buffer.slice(0, newline);
            buffer = buffer.slice(newline + 1);
            let ok = false;
            try {
              const command = parseCommand(line);
              ok = command !== undefined && apply(command);
            } catch {
              ok = false;
            }
            socket.write(`${JSON.stringify({ ok })}\n`);
          }
        },
        close() {
          setTimeout(() => connect(0), 500);
        },
        connectError() {
          if (attempt < 600) setTimeout(() => connect(attempt + 1), 100);
        },
      },
    }).catch(() => {
      if (attempt < 600) setTimeout(() => connect(attempt + 1), 100);
    });
  };
  connect(0);

  return {
    apply,
    /** Resolves when the host sends `start`. */
    started,
    stop: () => {
      channelOpen = false;
      for (const listener of listeners) listener.stop();
      for (const tunnel of tunnels.values()) tunnel.stop();
    },
  };
};

const main = async () => {
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed === "version") {
    console.log(`oc-sandbox-guest ${GUEST_VERSION}`);
    return;
  }
  const guest = startGuest(parsed);
  if (parsed.command.length === 0) return; // relay only, until killed
  const released = await Promise.race([
    guest.started.then(() => true),
    Bun.sleep(START_TIMEOUT_MS).then(() => false),
  ]);
  if (!released) console.error("oc-sandbox-guest: no start from host; running anyway");
  const child = Bun.spawn([...parsed.command], {
    stdio: ["inherit", "inherit", "inherit"],
    env: process.env,
  });
  for (const signal of ["SIGTERM", "SIGINT", "SIGHUP"] as const) {
    process.on(signal, () => child.kill(signal));
  }
  const code = await child.exited;
  guest.stop();
  process.exit(code);
};

if (import.meta.main) void main();
