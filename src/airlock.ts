import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, posix } from "node:path";

import { Effect, Schema } from "effect";

import { GUEST } from "./runners/common";
import { CommandFailed, execOk } from "./util";

class AirlockError extends Schema.TaggedError<AirlockError>()("AirlockError", {
  reason: Schema.Literals(["not_a_repo", "copy_failed", "init_failed", "fetch_failed", "tripwire"]),
  detail: Schema.String,
}) {}

/** Git with hooks, fsmonitor and other repo-controlled helpers turned off. */
const SAFE_GIT: ReadonlyArray<string> = [
  "git",
  "-c",
  "core.hooksPath=/dev/null",
  "-c",
  "core.fsmonitor=false",
  "-c",
  "transfer.fsckObjects=true",
  "-c",
  "fetch.fsckObjects=true",
  "-c",
  "protocol.file.allow=always",
];

const gitEnv = (): Record<string, string | undefined> => ({
  ...process.env,
  GIT_CONFIG_NOSYSTEM: "1",
  GIT_TERMINAL_PROMPT: "0",
});

const git = (args: ReadonlyArray<string>, cwd?: string) =>
  execOk([...SAFE_GIT, ...args], { env: gitEnv(), ...(cwd === undefined ? {} : { cwd }) }).pipe(
    Effect.map((result) => result.stdout.trim()),
  );

export type Materialized = {
  readonly hostRepo: string;
  readonly hostObjects: string;
  readonly workspace: string;
  readonly baseCommit: string;
  readonly branch: string;
};

/**
 * Copy the host worktree `hostRepo` into `dest` with `cp --reflink=auto -a` (no `.git`),
 * then give it a private `.git` whose `objects/info/alternates` points at the host
 * object store, which the runner mounts read-only.
 */
const initFailed = (e: CommandFailed) =>
  new AirlockError({ reason: "init_failed", detail: e.stderr });
const fetchFailed = (e: CommandFailed) =>
  new AirlockError({ reason: "fetch_failed", detail: e.stderr });

export const materialize = (hostRepo: string, dest: string) =>
  Effect.gen(function* () {
    const hostObjects = yield* git(
      ["rev-parse", "--path-format=absolute", "--git-path", "objects"],
      hostRepo,
    ).pipe(Effect.mapError((e) => new AirlockError({ reason: "not_a_repo", detail: e.stderr })));
    const top = yield* git(["rev-parse", "--show-toplevel"], hostRepo).pipe(
      Effect.mapError((e) => new AirlockError({ reason: "not_a_repo", detail: e.stderr })),
    );
    const baseCommit = yield* git(["rev-parse", "HEAD"], top).pipe(
      Effect.mapError((e) => new AirlockError({ reason: "not_a_repo", detail: e.stderr })),
    );
    const branch = yield* git(["rev-parse", "--abbrev-ref", "HEAD"], top).pipe(
      Effect.orElseSucceed(() => "HEAD"),
    );
    rmSync(dest, { recursive: true, force: true });
    mkdirSync(dest, { recursive: true, mode: 0o700 });
    const entries = readdirSync(top).filter((name) => name !== ".git");
    if (entries.length > 0) {
      yield* execOk([
        "cp",
        "--reflink=auto",
        "-a",
        "--",
        ...entries.map((e) => join(top, e)),
        dest,
      ]).pipe(
        Effect.mapError((e) => new AirlockError({ reason: "copy_failed", detail: e.stderr })),
      );
    }
    yield* git(
      ["init", "-q", "--initial-branch", branch === "HEAD" ? "sandbox" : branch],
      dest,
    ).pipe(Effect.mapError(initFailed));
    // Two lines. The host path serves host-side `land` (and is the workspace's own store when seen
    // from inside the sandbox, which git skips). The guest path is where the runners mount the
    // host store read-only; on the host it dangles, and git only warns about it.
    writeFileSync(
      join(dest, ".git", "objects", "info", "alternates"),
      `${hostObjects}\n${GUEST.hostObjects}\n`,
    );
    yield* git(["update-ref", "HEAD", baseCommit], dest).pipe(Effect.mapError(initFailed));
    yield* git(["reset", "-q"], dest).pipe(Effect.mapError(initFailed));
    yield* git(["config", "user.name", "oc-sandbox"], dest).pipe(Effect.mapError(initFailed));
    yield* git(["config", "user.email", "oc-sandbox@localhost"], dest).pipe(
      Effect.mapError(initFailed),
    );
    return {
      hostRepo: top,
      hostObjects,
      workspace: dest,
      baseCommit,
      branch,
    } satisfies Materialized;
  });

// ---------------------------------------------------------------------------
// Tripwires

export type TreeEntry = {
  readonly path: string;
  readonly mode: string;
  /** Symlink target, for mode 120000. */
  readonly target?: string;
  /** The ref deletes this path; `mode` is the old mode. */
  readonly deleted?: boolean;
};

export type Tripwire = {
  readonly path: string;
  readonly rule:
    | "workflow"
    | "agent_config"
    | "envrc"
    | "mcp_config"
    | "submodules"
    | "escaping_symlink"
    | "exec_hook";
};

const HOOK_NAMES = new Set([
  "applypatch-msg",
  "pre-applypatch",
  "post-applypatch",
  "pre-commit",
  "pre-merge-commit",
  "prepare-commit-msg",
  "commit-msg",
  "post-commit",
  "pre-rebase",
  "post-checkout",
  "post-merge",
  "pre-push",
  "pre-receive",
  "update",
  "post-receive",
  "post-update",
  "reference-transaction",
  "push-to-checkout",
  "pre-auto-gc",
  "post-rewrite",
  "sendemail-validate",
  "fsmonitor-watchman",
]);

const HOOK_DIRS = /(^|\/)(\.husky|\.githooks|\.git-hooks|githooks|hooks)\//;

/** Rules for paths a sandbox may not change without a human looking. */
export const tripwireFor = (entry: TreeEntry): Tripwire["rule"] | undefined => {
  const path = entry.path;
  const base = posix.basename(path);
  if (path.startsWith(".github/workflows/")) return "workflow";
  if (/^\.claude(\/|$)/.test(path) || /(^|\/)\.claude\//.test(path)) return "agent_config";
  if (base === ".envrc") return "envrc";
  if (base === ".mcp.json") return "mcp_config";
  if (path === ".gitmodules") return "submodules";
  // Removing a link or a hook is safe; the path rules above still apply to deletions.
  if (entry.deleted === true) return undefined;
  if (entry.mode === "120000") {
    const target = entry.target ?? "";
    if (target.startsWith("/")) return "escaping_symlink";
    const resolved = posix.normalize(posix.join(posix.dirname(path), target));
    if (resolved === ".." || resolved.startsWith("../")) return "escaping_symlink";
    if (/(^|\/)\.git(\/|$)/.test(resolved)) return "escaping_symlink";
  }
  if (entry.mode === "100755" && (HOOK_DIRS.test(path) || HOOK_NAMES.has(base))) return "exec_hook";
  return undefined;
};

export const scanTripwires = (entries: ReadonlyArray<TreeEntry>): ReadonlyArray<Tripwire> =>
  entries.flatMap((entry) => {
    const rule = tripwireFor(entry);
    return rule === undefined ? [] : [{ path: entry.path, rule }];
  });

/** Changed entries between `base` and `ref` in `repo`, with modes and symlink targets. */
const changedEntries = (repo: string, base: string, ref: string) =>
  Effect.gen(function* () {
    const raw = yield* git(
      ["diff", "--raw", "-z", "--no-abbrev", "--no-renames", base, ref, "--"],
      repo,
    );
    const fields = raw.split("\0");
    const entries: Array<TreeEntry> = [];
    for (let i = 0; i + 1 < fields.length; i += 2) {
      const meta = fields[i] ?? "";
      const path = fields[i + 1] ?? "";
      const [oldMode = "", mode = "", , object = "", status = ""] = meta
        .replace(/^:/, "")
        .split(" ");
      if (path === "") continue;
      if (status === "D") {
        entries.push({ path, mode: oldMode, deleted: true });
      } else if (mode === "120000") {
        const target = yield* git(["cat-file", "blob", object], repo);
        entries.push({ path, mode, target });
      } else {
        entries.push({ path, mode });
      }
    }
    return entries;
  });

const isTreeType = (value: string): value is TreeNode["type"] =>
  value === "tree" || value === "blob" || value === "link" || value === "commit";
type TreeNode = { readonly type: "tree" | "blob" | "link" | "commit"; readonly target?: string };

const MAX_LINK_HOPS = 40;

/**
 * Whether the symlink at `path` resolves outside the repo or into `.git` when the tree is
 * checked out. It follows every link on the way, as the kernel does, so `dir -> .` plus
 * `escape -> dir/../x` is caught even though each target looks safe on its own.
 */
export const linkEscapes = (tree: ReadonlyMap<string, TreeNode>, path: string): boolean => {
  const at = tree.get(path);
  if (at?.type !== "link") return false;
  const cur: Array<string> = posix.dirname(path) === "." ? [] : posix.dirname(path).split("/");
  const queue: Array<string> = [];
  const pushTarget = (target: string): boolean => {
    if (target.startsWith("/")) return false;
    queue.unshift(...target.split("/"));
    return true;
  };
  if (!pushTarget(at.target ?? "")) return true;
  let hops = 1;
  while (queue.length > 0) {
    const part = queue.shift() ?? "";
    if (part === "" || part === ".") continue;
    if (part === "..") {
      if (cur.length === 0) return true;
      cur.pop();
      continue;
    }
    if (part === ".git") return true;
    const node = tree.get([...cur, part].join("/"));
    if (node?.type === "link") {
      hops += 1;
      if (hops > MAX_LINK_HOPS || !pushTarget(node.target ?? "")) return true;
      continue;
    }
    cur.push(part);
  }
  return false;
};

/** Every symlink in `ref`'s tree that escapes, as `path\0target` keys. */
const escapingLinks = (repo: string, ref: string) =>
  Effect.gen(function* () {
    const raw = yield* git(["ls-tree", "-r", "-t", "-z", "--full-tree", ref], repo);
    const tree = new Map<string, TreeNode>();
    const links: Array<{ path: string; object: string }> = [];
    for (const line of raw.split("\0")) {
      const tab = line.indexOf("\t");
      if (tab === -1) continue;
      const [mode = "", type = "", object = ""] = line.slice(0, tab).split(" ");
      const path = line.slice(tab + 1);
      if (mode === "120000") links.push({ path, object });
      else tree.set(path, { type: isTreeType(type) ? type : "blob" });
    }
    for (const link of links) {
      const target = yield* git(["cat-file", "blob", link.object], repo);
      tree.set(link.path, { type: "link", target });
    }
    return new Set(
      links
        .filter((link) => linkEscapes(tree, link.path))
        .map((link) => `${link.path}\0${tree.get(link.path)?.target ?? ""}`),
    );
  });

type LandResult = {
  readonly refs: ReadonlyArray<string>;
  readonly changed: number;
  readonly tripwires: ReadonlyArray<Tripwire>;
};

const readHeadRef = (workspace: string) => {
  try {
    const head = readFileSync(join(workspace, ".git", "HEAD"), "utf8").trim();
    return head.startsWith("ref: refs/heads/") ? head.slice("ref: ".length) : undefined;
  } catch {
    return undefined;
  }
};

/**
 * Land sandbox work on the host. The sandbox controls its own `.git/config`, so the host never
 * runs index or worktree commands against it: it fetches the sandbox refs (upload-pack only)
 * into a host-owned temporary repo, snapshots uncommitted files there with host config, then
 * fetches into `refs/sandbox/<id>/*` with hooks off and fsck on. Each ref is scanned; on any
 * tripwire the fetched refs are deleted and landing fails.
 */
export const land = (options: {
  readonly id: string;
  readonly hostRepo: string;
  readonly workspace: string;
  readonly baseCommit: string;
  readonly allowTripwires?: boolean;
}) =>
  Effect.gen(function* () {
    const prefix = `refs/sandbox/${options.id}`;
    const staging = mkdtempSync(join(tmpdir(), "oc-sandbox-land-"));
    yield* Effect.ensuring(
      Effect.gen(function* () {
        yield* git(["init", "-q", "--bare", staging]).pipe(Effect.mapError(fetchFailed));
        const hostObjects = yield* hostObjectsOf(options.hostRepo);
        writeFileSync(join(staging, "objects", "info", "alternates"), `${hostObjects}\n`);
        yield* git([
          "--git-dir",
          staging,
          "fetch",
          "-q",
          "--no-tags",
          options.workspace,
          "+refs/heads/*:refs/heads/*",
        ]).pipe(Effect.mapError(fetchFailed));
        const headRef = readHeadRef(options.workspace);
        const head =
          headRef === undefined
            ? options.baseCommit
            : yield* git(["--git-dir", staging, "rev-parse", "--verify", "-q", headRef]).pipe(
                Effect.orElseSucceed(() => options.baseCommit),
              );
        const env = {
          ...process.env,
          GIT_CONFIG_NOSYSTEM: "1",
          GIT_DIR: staging,
          GIT_WORK_TREE: options.workspace,
          GIT_INDEX_FILE: join(staging, "landing.index"),
        };
        const run = (args: ReadonlyArray<string>) =>
          execOk([...SAFE_GIT, ...args], { env, cwd: options.workspace }).pipe(
            Effect.map((r) => r.stdout.trim()),
            Effect.mapError(fetchFailed),
          );
        yield* run(["read-tree", head]);
        yield* run(["add", "-A", "--", "."]);
        const tree = yield* run(["write-tree"]);
        const headTree = yield* run(["rev-parse", `${head}^{tree}`]);
        if (tree !== headTree) {
          const commit = yield* run([
            "-c",
            "user.name=oc-sandbox",
            "-c",
            "user.email=oc-sandbox@localhost",
            "commit-tree",
            tree,
            "-p",
            head,
            "-m",
            "oc-sandbox: uncommitted work",
          ]);
          yield* run(["update-ref", "refs/heads/oc-sandbox-uncommitted", commit]);
        }
        yield* git(
          [
            "fetch",
            "-q",
            "--no-tags",
            "--no-write-fetch-head",
            staging,
            `+refs/heads/*:${prefix}/*`,
          ],
          options.hostRepo,
        ).pipe(Effect.mapError(fetchFailed));
      }),
      Effect.sync(() => rmSync(staging, { recursive: true, force: true })),
    );
    const refs = (yield* git(
      ["for-each-ref", "--format=%(refname)", `${prefix}/`],
      options.hostRepo,
    ).pipe(Effect.mapError(fetchFailed)))
      .split("\n")
      .filter((r) => r !== "");
    const tripwires: Array<Tripwire> = [];
    let changed = 0;
    // Links that already escaped at the base are the host's own; only new ones trip.
    const baseEscapes = yield* escapingLinks(options.hostRepo, options.baseCommit);
    for (const ref of refs) {
      const entries = yield* changedEntries(options.hostRepo, options.baseCommit, ref);
      changed += entries.length;
      const found = scanTripwires(entries);
      tripwires.push(...found);
      for (const key of yield* escapingLinks(options.hostRepo, ref)) {
        const path = key.slice(0, key.indexOf("\0"));
        if (!baseEscapes.has(key) && !found.some((t) => t.path === path))
          tripwires.push({ path, rule: "escaping_symlink" });
      }
    }
    if (tripwires.length > 0 && options.allowTripwires !== true) {
      for (const ref of refs) yield* git(["update-ref", "-d", ref], options.hostRepo);
      return yield* new AirlockError({
        reason: "tripwire",
        detail: tripwires.map((t) => `${t.rule}:${t.path}`).join(","),
      });
    }
    return { refs, changed, tripwires } satisfies LandResult;
  }).pipe(Effect.catchTag("CommandFailed", (e) => Effect.fail(fetchFailed(e))));

/** The host repo's absolute objects dir; fails rather than write an empty `alternates` line. */
const hostObjectsOf = (hostRepo: string) =>
  git(["rev-parse", "--path-format=absolute", "--git-path", "objects"], hostRepo).pipe(
    Effect.mapError((e) => new AirlockError({ reason: "not_a_repo", detail: e.stderr })),
    Effect.filterOrFail(
      (path) => path !== "",
      () => new AirlockError({ reason: "not_a_repo", detail: "no_objects_dir" }),
    ),
  );
