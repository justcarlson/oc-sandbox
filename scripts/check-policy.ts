import { lstatSync, readFileSync, readlinkSync } from "node:fs";

import { Option, Schema } from "effect";

import manifest from "../package.json";

const fail = (message: string) => {
  console.error(message);
  process.exitCode = 1;
};

const version = manifest.dependencies.effect;
if (!/^4\.\d+\.\d+$/.test(version) || manifest.packageManager !== `bun@${Bun.version}`)
  fail("Use the pinned Bun version and an exact stable Effect v4 release");
const pin = Schema.Literal(version);
const runtime = Schema.Struct({ effect: pin, "@effect/platform-bun": pin });
if (
  Option.isNone(
    Schema.decodeUnknownOption(runtime, { onExcessProperty: "error" })(manifest.dependencies),
  ) ||
  "optionalDependencies" in manifest ||
  "peerDependencies" in manifest
)
  fail("Only effect and the aligned Bun platform belong in runtime dependencies");
if (!("@effect/vitest" in manifest.devDependencies)) fail("Missing @effect/vitest");
for (const [name, value] of Object.entries(manifest.devDependencies)) {
  if ((name === "effect" || name.startsWith("@effect/")) && value !== version)
    fail(`Pin ${name} to ${version}`);
}

const lines = (file: string) => readFileSync(file, "utf8").split(/\r?\n/).filter(Boolean);
const rules = new Set<string>();
if (readlinkSync("CLAUDE.md") !== "AGENTS.md") fail("CLAUDE.md must link to AGENTS.md");
const [title, ...notes] = lines("AGENTS.md");
if (title !== "# Agent notes" || notes.length === 0) fail("Missing agent notes");
for (const line of notes) {
  const id = /^- \*\*([A-Z][a-z]+)\*\* \S/.exec(line)?.[1];
  if (!id || rules.has(id)) fail("Use one uniquely named rule per AGENTS.md line");
  else rules.add(id);
}

const files = Bun.spawnSync(["git", "ls-files", "-z"]);
if (files.exitCode !== 0) fail("Could not list tracked enforcers");
const tracked = new Set(files.stdout.toString().split("\0"));
const map = lines("ENFORCEMENT.md");
const rows = map.filter((line) => line.startsWith("|"));
for (const row of rows.slice(2)) {
  const cells = row.split("|").map((part) => part.trim());
  const [, id, kind, paths] = cells;
  if (cells.length !== 5 || !id || !kind || !paths || cells[4] !== "") {
    fail(`Malformed enforcement row: ${row}`);
    continue;
  }
  if (!rules.delete(id)) fail(`Unknown or duplicate rule: ${id}`);
  if (kind === "judgment" && paths === "-") continue;
  if (!["hook + prose", "enforceable", "restates code"].includes(kind)) fail(`Bad class: ${id}`);
  if (!/^`[\w./-]+`(?: +`[\w./-]+`)*$/.test(paths)) fail(`Invalid enforcer list: ${id}`);
}
// Backticks identify file references in both the current map and the conversion notes.
for (const [, path] of map.join("\n").matchAll(/`([^`]+)`/g)) {
  if (!path || !tracked.has(path) || !lstatSync(path, { throwIfNoEntry: false })?.isFile())
    fail(`Missing enforcer: ${path}`);
}
for (const id of rules) fail(`Unmapped AGENTS.md rule: ${id}`);
if (!process.exitCode) console.log("Agent rules, dependencies and Effect errors checked");
