import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "@effect/vitest";
import { Effect } from "effect";

import { land, linkEscapes, materialize, scanTripwires, tripwireFor } from "../src/airlock";

const env = {
  ...process.env,
  GIT_CONFIG_NOSYSTEM: "1",
  GIT_CONFIG_GLOBAL: "/dev/null",
  GIT_AUTHOR_NAME: "test",
  GIT_AUTHOR_EMAIL: "test@example.invalid",
  GIT_COMMITTER_NAME: "test",
  GIT_COMMITTER_EMAIL: "test@example.invalid",
};

const git = (cwd: string, ...args: Array<string>) => {
  const result = Bun.spawnSync(["git", ...args], { cwd, env });
  if (result.exitCode !== 0) throw new Error(`git ${args.join(" ")}: ${result.stderr.toString()}`);
  return result.stdout.toString().trim();
};

const hostRepo = () => {
  const root = mkdtempSync(join(tmpdir(), "oc-sbx-airlock-"));
  const repo = join(root, "repo");
  mkdirSync(repo);
  git(repo, "init", "-q", "-b", "main");
  writeFileSync(join(repo, "README.md"), "hello\n");
  git(repo, "add", ".");
  git(repo, "commit", "-q", "-m", "init");
  return { root, repo };
};

const deleted = (path: string, mode: string) => ({ path, mode, deleted: true });

describe("tripwires", () => {
  it("flags workflows, agent config, envrc, MCP config, submodules and hooks", () => {
    expect(tripwireFor({ path: ".github/workflows/ci.yml", mode: "100644" })).toBe("workflow");
    expect(tripwireFor({ path: ".claude/settings.json", mode: "100644" })).toBe("agent_config");
    expect(tripwireFor({ path: "pkg/.claude/hooks.json", mode: "100644" })).toBe("agent_config");
    expect(tripwireFor({ path: "sub/.envrc", mode: "100644" })).toBe("envrc");
    expect(tripwireFor({ path: ".mcp.json", mode: "100644" })).toBe("mcp_config");
    expect(tripwireFor({ path: ".gitmodules", mode: "100644" })).toBe("submodules");
    expect(tripwireFor({ path: ".husky/pre-commit", mode: "100755" })).toBe("exec_hook");
    expect(tripwireFor({ path: "tools/post-checkout", mode: "100755" })).toBe("exec_hook");
  });

  it("flags symlinks that escape the tree or point into .git", () => {
    expect(tripwireFor({ path: "a/link", mode: "120000", target: "/etc/passwd" })).toBe(
      "escaping_symlink",
    );
    expect(tripwireFor({ path: "a/link", mode: "120000", target: "../../outside" })).toBe(
      "escaping_symlink",
    );
    expect(tripwireFor({ path: "link", mode: "120000", target: ".git/config" })).toBe(
      "escaping_symlink",
    );
    expect(tripwireFor({ path: "a/link", mode: "120000", target: "../b/file" })).toBeUndefined();
  });

  it("applies path rules to deletions but not link or hook rules", () => {
    expect(tripwireFor(deleted(".github/workflows/ci.yml", "100644"))).toBe("workflow");
    expect(tripwireFor(deleted(".envrc", "100644"))).toBe("envrc");
    expect(tripwireFor(deleted("a/link", "120000"))).toBeUndefined();
    expect(tripwireFor(deleted(".husky/pre-commit", "100755"))).toBeUndefined();
  });

  it("follows link chains through the tree", () => {
    const tree = new Map([
      ["dir", { type: "link" as const, target: "." }],
      ["escape", { type: "link" as const, target: "dir/../outside" }],
      ["sub", { type: "tree" as const }],
      ["sub/ok", { type: "link" as const, target: "../dir/README.md" }],
      ["loop", { type: "link" as const, target: "loop" }],
      ["gitdir", { type: "link" as const, target: "sub/../.git" }],
    ]);
    // Each target alone stays in the tree; together `escape` resolves to `../outside`.
    expect(tripwireFor({ path: "escape", mode: "120000", target: "dir/../outside" })).toBe(
      undefined,
    );
    expect(linkEscapes(tree, "escape")).toBe(true);
    expect(linkEscapes(tree, "dir")).toBe(false);
    expect(linkEscapes(tree, "sub/ok")).toBe(false);
    expect(linkEscapes(tree, "loop")).toBe(true);
    expect(linkEscapes(tree, "gitdir")).toBe(true);
  });

  it("ignores ordinary files", () => {
    expect(
      scanTripwires([
        { path: "src/index.ts", mode: "100644" },
        { path: "bin/tool", mode: "100755" },
      ]),
    ).toEqual([]);
  });
});

describe("airlock", () => {
  it.effect("materializes a private .git that borrows host objects", () =>
    Effect.gen(function* () {
      const { root, repo } = hostRepo();
      const dest = join(root, "ws");
      const result = yield* materialize(repo, dest);
      expect(readFileSync(join(dest, "README.md"), "utf8")).toBe("hello\n");
      expect(existsSync(join(dest, ".git", "objects", "info", "alternates"))).toBe(true);
      expect(result.baseCommit).toBe(git(repo, "rev-parse", "HEAD"));
      expect(git(dest, "rev-parse", "HEAD")).toBe(result.baseCommit);
    }),
  );

  it.effect("lands commits and uncommitted work under refs/sandbox/<id>/", () =>
    Effect.gen(function* () {
      const { root, repo } = hostRepo();
      const dest = join(root, "ws");
      const base = yield* materialize(repo, dest);
      writeFileSync(join(dest, "feature.ts"), "export {};\n");
      git(dest, "add", "feature.ts");
      git(dest, "commit", "-q", "-m", "feature");
      writeFileSync(join(dest, "draft.md"), "wip\n");
      const result = yield* land({
        id: "t1",
        hostRepo: repo,
        workspace: dest,
        baseCommit: base.baseCommit,
      });
      expect(result.tripwires).toEqual([]);
      expect(result.refs).toContain("refs/sandbox/t1/oc-sandbox-uncommitted");
      expect(git(repo, "show", "refs/sandbox/t1/oc-sandbox-uncommitted:draft.md")).toBe("wip");
      // The host working tree and branches are untouched.
      expect(existsSync(join(repo, "feature.ts"))).toBe(false);
      expect(git(repo, "rev-parse", "main")).toBe(base.baseCommit);
    }),
  );

  it.effect("refuses to land a tripwire and deletes the fetched refs", () =>
    Effect.gen(function* () {
      const { root, repo } = hostRepo();
      const dest = join(root, "ws");
      const base = yield* materialize(repo, dest);
      mkdirSync(join(dest, ".github", "workflows"), { recursive: true });
      writeFileSync(join(dest, ".github", "workflows", "pwn.yml"), "on: push\n");
      git(dest, "add", ".");
      git(dest, "commit", "-q", "-m", "sneaky");
      const error = yield* Effect.flip(
        land({ id: "t2", hostRepo: repo, workspace: dest, baseCommit: base.baseCommit }),
      );
      expect(error.reason).toBe("tripwire");
      expect(error.detail).toContain("workflow:.github/workflows/pwn.yml");
      expect(git(repo, "for-each-ref", "refs/sandbox/t2/")).toBe("");
    }),
  );

  it.effect("refuses to land the deletion of a protected path", () =>
    Effect.gen(function* () {
      const { root, repo } = hostRepo();
      mkdirSync(join(repo, ".github", "workflows"), { recursive: true });
      writeFileSync(join(repo, ".github", "workflows", "ci.yml"), "on: push\n");
      git(repo, "add", ".");
      git(repo, "commit", "-q", "-m", "ci");
      const dest = join(root, "ws");
      const base = yield* materialize(repo, dest);
      rmSync(join(dest, ".github"), { recursive: true });
      git(dest, "add", "-A");
      git(dest, "commit", "-q", "-m", "drop ci");
      const error = yield* Effect.flip(
        land({ id: "t3", hostRepo: repo, workspace: dest, baseCommit: base.baseCommit }),
      );
      expect(error.reason).toBe("tripwire");
      expect(error.detail).toContain("workflow:.github/workflows/ci.yml");
    }),
  );

  it.effect("refuses a symlink chain that escapes, but keeps the host's own links", () =>
    Effect.gen(function* () {
      const { root, repo } = hostRepo();
      symlinkSync("/usr/share", join(repo, "host-link"));
      git(repo, "add", ".");
      git(repo, "commit", "-q", "-m", "host link");
      const dest = join(root, "ws");
      const base = yield* materialize(repo, dest);
      symlinkSync(".", join(dest, "dir"));
      symlinkSync("dir/../outside", join(dest, "escape"));
      git(dest, "add", ".");
      git(dest, "commit", "-q", "-m", "chain");
      const error = yield* Effect.flip(
        land({ id: "t4", hostRepo: repo, workspace: dest, baseCommit: base.baseCommit }),
      );
      expect(error.reason).toBe("tripwire");
      expect(error.detail).toBe("escaping_symlink:escape");
    }),
  );

  it.effect("never runs hooks from the sandbox's .git", () =>
    Effect.gen(function* () {
      const { root, repo } = hostRepo();
      const dest = join(root, "ws");
      const base = yield* materialize(repo, dest);
      const marker = join(root, "hook-ran");
      mkdirSync(join(dest, ".git", "hooks"), { recursive: true });
      for (const hook of ["pre-commit", "post-checkout", "reference-transaction", "pre-auto-gc"]) {
        writeFileSync(join(dest, ".git", "hooks", hook), `#!/bin/sh\ntouch ${marker}\n`, {
          mode: 0o755,
        });
      }
      git(dest, "config", "core.fsmonitor", `touch ${marker}`);
      const index = join(dest, ".git", "index");
      writeFileSync(index, "untrusted index");
      writeFileSync(join(dest, "x.txt"), "x\n");
      yield* land({ id: "t3", hostRepo: repo, workspace: dest, baseCommit: base.baseCommit });
      expect(git(repo, "show", "refs/sandbox/t3/oc-sandbox-uncommitted:x.txt")).toBe("x");
      expect(readFileSync(index, "utf8")).toBe("untrusted index");
      expect(existsSync(marker)).toBe(false);
    }),
  );
});
