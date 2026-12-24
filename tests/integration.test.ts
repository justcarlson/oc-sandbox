// Real Linux integration: bwrap and the live-mount holder namespace.
// Compiled-binary builds are covered by `build:smoke` in `bun run ci`.
// Skips as a whole when bwrap or unprivileged user namespaces are not available.
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "@effect/vitest";
import { Effect, Fiber, Schema } from "effect";

import { land } from "../src/airlock";
import { call } from "../src/control";
import { RO_SCRIPT } from "../src/live-mounts";
import { SandboxSpec } from "../src/spec";
import { up } from "../src/supervisor";
import { sandboxPaths } from "../src/util";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const probe = (argv: Array<string>) => {
  try {
    return Bun.spawnSync(argv, { stdout: "ignore", stderr: "ignore" }).exitCode === 0;
  } catch {
    return false;
  }
};
const hasBwrap =
  Bun.which("bwrap") !== null && Bun.which("unshare") !== null && Bun.which("nsenter") !== null;
const userns =
  hasBwrap &&
  probe(["bwrap", "--unshare-all", "--ro-bind", "/", "/", "true"]) &&
  probe(["unshare", "-Ur", "true"]);
const OPENCODE = "/usr/lib/opencode/opencode";
const hasOpencode = existsSync(OPENCODE);

const spec = (fields: Record<string, unknown>) =>
  Schema.decodeUnknownSync(SandboxSpec)({ name: "itest", airlock: false, ...fields });

const workdir = () => mkdtempSync(join(tmpdir(), "oc-sbx-it-"));

describe.skipIf(!userns)("bwrap sandbox", () => {
  it.skipIf(!hasOpencode)(
    "runs the host opencode and hides ~/.ssh",
    async () => {
      const ws = workdir();
      const script = [
        `${OPENCODE} --version > version.txt 2>&1`,
        `ls "$HOME/.ssh" > ssh.txt 2>&1 || true`,
        `test -e /proc/1/root/etc/shadow && echo visible > shadow.txt || echo hidden > shadow.txt`,
      ].join("; ");
      const result = await Effect.runPromise(
        up({
          spec: spec({ workspace: ws }),
          baseDir: ws,
          id: "it-version",
          command: ["sh", "-c", script],
          eventsPath: join(ws, ".events"),
        }),
      );
      expect(result.code).toBe(0);
      expect(readFileSync(join(ws, "version.txt"), "utf8").trim()).toMatch(/\d+\.\d+\.\d+/);
      expect(readFileSync(join(ws, "ssh.txt"), "utf8")).toContain("No such file or directory");
      expect(readFileSync(join(ws, "shadow.txt"), "utf8").trim()).toBe("hidden");
      const event = JSON.parse(readFileSync(join(ws, ".events"), "utf8").trim()) as Record<
        string,
        unknown
      >;
      expect(event).toMatchObject({ event: "sandbox.run", outcome: "success", tier: "bwrap" });
    },
    60_000,
  );

  it("propagates a live mount and its unmount into a running sandbox, read-only", async () => {
    const ws = workdir();
    const share = join(workdir(), "share");
    mkdirSync(share);
    writeFileSync(join(share, "hello.txt"), "from host\n");
    // The sandbox waits for the mount, records what it sees, then waits for the unmount.
    const script = [
      "i=0; while [ ! -f /mnt/live/share/hello.txt ] && [ $i -lt 400 ]; do sleep 0.05; i=$((i+1)); done",
      "cat /mnt/live/share/hello.txt > seen.txt",
      "(echo x > /mnt/live/share/write.txt) 2>/dev/null && echo rw > mode.txt || echo ro > mode.txt",
      "touch mounted.flag",
      "i=0; while [ -e /mnt/live/share/hello.txt ] && [ $i -lt 400 ]; do sleep 0.05; i=$((i+1)); done",
      "[ -e /mnt/live/share/hello.txt ] && echo still > after.txt || echo gone > after.txt",
    ].join("\n");
    let hostSocket = "";
    const ready = Promise.withResolvers<void>();
    const fiber = Effect.runFork(
      up({
        spec: spec({ workspace: ws }),
        baseDir: ws,
        id: "it-live",
        command: ["sh", "-c", script],
        eventsPath: join(ws, ".events"),
        onReady: (record) => {
          hostSocket = record.host_socket;
          ready.resolve();
        },
      }),
    );
    // Fail fast if the sandbox dies before it is ready.
    void Effect.runPromise(Fiber.await(fiber)).then((exit) =>
      ready.reject(new Error(`exited early: ${String(exit)}`)),
    );
    await ready.promise;
    const started = Date.now();
    const grant = (await Effect.runPromise(
      call(hostSocket, {
        method: "allow",
        params: { kind: "mount", value: share, as: "share", mode: "ro" },
      }),
    )) as { path: string };
    expect(grant.path).toBe("/mnt/live/share");
    const denied = await Effect.runPromise(
      Effect.flip(
        call(hostSocket, {
          method: "allow",
          params: { kind: "mount", value: join(homedir(), ".ssh") },
        }),
      ),
    );
    expect(denied.detail).toContain("sensitive_path");
    while (!existsSync(join(ws, "mounted.flag")) && Date.now() - started < 20_000)
      await Bun.sleep(50);
    await Effect.runPromise(call(hostSocket, { method: "umount", params: { name: "share" } }));
    const exit = await Effect.runPromise(Fiber.await(fiber));
    expect(exit._tag).toBe("Success");
    expect(readFileSync(join(ws, "seen.txt"), "utf8")).toBe("from host\n");
    expect(readFileSync(join(ws, "mode.txt"), "utf8").trim()).toBe("ro");
    expect(existsSync(join(share, "write.txt"))).toBe(false);
    expect(readFileSync(join(ws, "after.txt"), "utf8").trim()).toBe("gone");
    const events = readFileSync(join(ws, ".events"), "utf8")
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l) as Record<string, unknown>);
    expect(events.map((e) => `${e["event"]}:${e["action"] ?? e["outcome"]}`)).toEqual([
      "sandbox.grant:allow",
      "sandbox.grant:deny",
      "sandbox.grant:revoke",
      "sandbox.run:success",
    ]);
  }, 60_000);

  it("refuses unsafe live grants and leaves the policy unchanged", async () => {
    const ws = workdir();
    let hostSocket = "";
    const ready = Promise.withResolvers<void>();
    const fiber = Effect.runFork(
      up({
        spec: spec({ workspace: ws }),
        baseDir: ws,
        id: "it-deny",
        command: ["sleep", "30"],
        eventsPath: join(ws, ".events"),
        onReady: (record) => {
          hostSocket = record.host_socket;
          ready.resolve();
        },
      }),
    );
    void Effect.runPromise(Fiber.await(fiber)).then((exit) =>
      ready.reject(new Error(`exited early: ${String(exit)}`)),
    );
    await ready.promise;
    const refuse = (kind: string, value: string) =>
      Effect.runPromise(
        Effect.flip(call(hostSocket, { method: "allow", params: { kind, value } })),
      );
    const empty = {
      mounts: [],
      grants: [],
      policy: {
        models: [],
        llm_paths: [],
        egress_domains: [],
        mcp_tools: [],
        ports_in: [],
        ports_out: [],
      },
    };
    expect(await Effect.runPromise(call(hostSocket, { method: "status" }))).toMatchObject(empty);
    expect((await refuse("mount", homedir())).detail).toContain("sensitive_path");
    expect((await refuse("tool_bin", homedir())).detail).toContain("sensitive_path");
    expect((await refuse("port_out", "22")).detail).toContain("sensitive_port");
    expect((await refuse("tool_mcp", "delegate_task")).detail).toContain("blocked_tool");
    expect((await refuse("egress", "not a domain")).detail).toContain("bad_domain");
    expect((await refuse("env", "TOKEN")).detail).toContain("env_requires_restart");
    const status = await Effect.runPromise(call(hostSocket, { method: "status" }));
    expect(status).toMatchObject(empty);
    expect(JSON.stringify(status)).not.toContain("delegate_task");
    await Effect.runPromise(call(hostSocket, { method: "down" }));
    await Effect.runPromise(Fiber.await(fiber));
  }, 60_000);

  it("moves a read-only mount out of a staging dir whose parent is a shared mount", () => {
    // Ubuntu's /run/user/<uid> is shared; `mount --move` refuses to move from under it.
    const root = workdir();
    for (const dir of ["src", "run/.stage/data", "run/live/data"])
      mkdirSync(join(root, dir), { recursive: true });
    writeFileSync(join(root, "src", "f"), "x\n");
    const run = join(root, "run");
    const result = Bun.spawnSync(
      [
        "unshare",
        "-Ur",
        "-m",
        "--propagation",
        "unchanged",
        "sh",
        "-c",
        `mount -n --bind "$5" "$5"; mount -n --make-shared "$5"; ${RO_SCRIPT}; cat "$2/f"; ! touch "$2/w" 2>/dev/null`,
        "sh",
        join(root, "src"),
        join(run, "live", "data"),
        join(run, ".stage", "data"),
        join(run, ".stage"),
        run,
      ],
      { stdout: "pipe", stderr: "pipe" },
    );
    expect(result.exitCode, result.stderr.toString()).toBe(0);
    expect(result.stdout.toString()).toBe("x\n");
  });

  it("puts tool_bin grants on the guest PATH", async () => {
    const ws = workdir();
    const tool = join(workdir(), "hello-tool");
    writeFileSync(tool, "#!/bin/sh\necho tool-ran\n", { mode: 0o755 });
    const script = [
      "i=0; while ! command -v hello-tool >/dev/null && [ $i -lt 400 ]; do sleep 0.05; i=$((i+1)); done",
      "hello-tool > tool.txt 2>&1",
      "command -v hello-tool > where.txt",
    ].join("\n");
    let hostSocket = "";
    const ready = Promise.withResolvers<void>();
    const fiber = Effect.runFork(
      up({
        spec: spec({ workspace: ws }),
        baseDir: ws,
        id: "it-tool",
        command: ["sh", "-c", script],
        eventsPath: join(ws, ".events"),
        onReady: (record) => {
          hostSocket = record.host_socket;
          ready.resolve();
        },
      }),
    );
    void Effect.runPromise(Fiber.await(fiber)).then((exit) =>
      ready.reject(new Error(`exited early: ${String(exit)}`)),
    );
    await ready.promise;
    const grant = (await Effect.runPromise(
      call(hostSocket, { method: "allow", params: { kind: "tool_bin", value: tool } }),
    )) as { path: string };
    expect(grant.path).toBe("/mnt/live/bin/hello-tool");
    const exit = await Effect.runPromise(Fiber.await(fiber));
    expect(exit._tag).toBe("Success");
    expect(readFileSync(join(ws, "tool.txt"), "utf8").trim()).toBe("tool-ran");
    expect(readFileSync(join(ws, "where.txt"), "utf8").trim()).toBe("/mnt/live/bin/hello-tool");
  }, 60_000);

  it.skipIf(Bun.which("bash") === null)(
    "starts the command only after spec mounts and port tunnels are in place",
    async () => {
      // Use a freshly built guest relay; `dist/` may not exist yet when tests run in CI.
      const bin = workdir();
      const guest = join(bin, "oc-sandbox-guest");
      const build = Bun.spawnSync(
        ["bun", "build", "--compile", join(repoRoot, "src/guest-shim.ts"), "--outfile", guest],
        { stdout: "ignore", stderr: "pipe" },
      );
      expect(build.exitCode, build.stderr.toString()).toBe(0);
      const server = Bun.listen({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          open(socket) {
            socket.end("pong\n");
          },
          data() {},
        },
      });
      const previous = process.env["OC_SANDBOX_GUEST"];
      process.env["OC_SANDBOX_GUEST"] = guest;
      try {
        const ws = workdir();
        const docs = join(workdir(), "docs");
        mkdirSync(docs);
        writeFileSync(join(docs, "input.txt"), "declared\n");
        // No waiting loop: the files must be there on the first try.
        const script = [
          "cat /mnt/live/docs/input.txt > seen.txt 2>&1",
          `exec 3<>/dev/tcp/127.0.0.1/${server.port} && head -n1 <&3 > port.txt 2>&1`,
        ].join("\n");
        const result = await Effect.runPromise(
          up({
            spec: spec({
              workspace: ws,
              mount: [{ host: docs, as: "docs" }],
              ports: { outbound: [server.port] },
            }),
            baseDir: ws,
            id: "it-start",
            command: ["bash", "-c", script],
            eventsPath: join(ws, ".events"),
          }),
        );
        expect(result.code).toBe(0);
        expect(readFileSync(join(ws, "seen.txt"), "utf8")).toBe("declared\n");
        expect(readFileSync(join(ws, "port.txt"), "utf8")).toBe("pong\n");
      } finally {
        server.stop(true);
        if (previous === undefined) delete process.env["OC_SANDBOX_GUEST"];
        else process.env["OC_SANDBOX_GUEST"] = previous;
      }
    },
    60_000,
  );

  it.skipIf(Bun.which("git") === null)(
    "K2: git add and commit work in a live airlock, and the work still lands",
    async () => {
      const identity = {
        GIT_AUTHOR_NAME: "a",
        GIT_AUTHOR_EMAIL: "a@example.com",
        GIT_COMMITTER_NAME: "a",
        GIT_COMMITTER_EMAIL: "a@example.com",
      };
      const git = (cwd: string, ...args: Array<string>) => {
        const result = Bun.spawnSync(["git", ...args], {
          cwd,
          env: { ...process.env, ...identity },
          stdout: "pipe",
          stderr: "pipe",
        });
        expect(result.exitCode, result.stderr.toString()).toBe(0);
        return result.stdout.toString().trim();
      };
      const repo = workdir();
      git(repo, "init", "-q", "--initial-branch", "main");
      writeFileSync(join(repo, "a.txt"), "base\n");
      git(repo, "add", "a.txt");
      git(repo, "commit", "-q", "-m", "base");
      const base = git(repo, "rev-parse", "HEAD");
      // The sandbox sees the host store read-only; its own `.git/objects` stays writable.
      const script = [
        "echo new > b.txt",
        "git add b.txt > add.txt 2>&1; echo $? > add.rc",
        "git commit -q -m sandbox-work > commit.txt 2>&1; echo $? > commit.rc",
        "git log --oneline > log.txt 2>&1",
        "git cat-file -t HEAD~1 > parent.txt 2>&1",
        "(echo x > /run/oc-sandbox/host-objects/probe) 2>/dev/null && echo rw > hostro.txt || echo ro > hostro.txt",
      ].join("\n");
      const id = "it-airlock";
      const result = await Effect.runPromise(
        up({
          spec: spec({ workspace: repo, airlock: true }),
          baseDir: repo,
          id,
          command: ["sh", "-c", script],
          eventsPath: join(repo, ".events"),
        }),
      );
      expect(result.code).toBe(0);
      const work = sandboxPaths(id).workspace;
      const read = (name: string) => readFileSync(join(work, name), "utf8");
      expect(read("add.txt"), "git add").not.toContain("Read-only file system");
      expect(read("add.rc").trim()).toBe("0");
      expect(read("commit.rc").trim()).toBe("0");
      expect(read("log.txt")).toContain("sandbox-work");
      expect(read("log.txt")).toContain("base");
      expect(read("parent.txt").trim()).toBe("commit");
      expect(read("hostro.txt").trim()).toBe("ro");
      const landed = await Effect.runPromise(
        land({ id, hostRepo: repo, workspace: work, baseCommit: base }),
      );
      // The scratch files the script left behind land as a separate uncommitted-work ref.
      expect(landed.refs).toContain(`refs/sandbox/${id}/main`);
      expect(git(repo, "log", "--format=%s", `refs/sandbox/${id}/main`).split("\n")).toEqual([
        "sandbox-work",
        "base",
      ]);
    },
    60_000,
  );
});
