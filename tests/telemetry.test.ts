import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "@effect/vitest";
import { Effect } from "effect";

import {
  emit,
  hash64,
  hostSlug,
  journalLine,
  keep,
  renderProm,
  selfCheck,
  withWideEvent,
  writeProm,
} from "../src/telemetry";

const grantRow = (overrides: Record<string, unknown> = {}) => ({
  event: "sandbox.grant",
  event_version: 1,
  grant_id: "g123",
  run_id: "0".repeat(31) + "1",
  host: "box",
  started_at: "2026-01-01T00:00:00.000Z",
  duration_ms: 3,
  grant_kind: "mount",
  action: "allow",
  mode: "ro",
  target_hash: hash64("/srv/data"),
  sensitive_override: 0,
  ttl_seconds: 0,
  outcome: "success",
  error_type: "",
  release: "0.1.0",
  ...overrides,
});

describe("wide-event self-check", () => {
  it.effect("accepts a well-formed row", () => Effect.asVoid(selfCheck(grantRow())));

  it.effect("rejects missing and extra keys", () =>
    Effect.gen(function* () {
      const { ttl_seconds: _, ...missing } = grantRow();
      expect((yield* Effect.flip(selfCheck(missing))).reason).toBe("key_set");
      expect((yield* Effect.flip(selfCheck(grantRow({ path: "/x" })))).reason).toBe("key_set");
      expect((yield* Effect.flip(selfCheck({ event: "nope" }))).reason).toBe("key_set");
    }),
  );

  it.effect("rejects secret-shaped values, raw paths and bad hashes", () =>
    Effect.gen(function* () {
      expect(
        (yield* Effect.flip(selfCheck(grantRow({ error_type: "sk-abcdefghijklmnopqrstuvwxyz" }))))
          .reason,
      ).toBe("secret_value");
      expect(
        (yield* Effect.flip(selfCheck(grantRow({ grant_id: "/home/user/.ssh" })))).reason,
      ).toBe("pattern");
      expect((yield* Effect.flip(selfCheck(grantRow({ target_hash: "abc" })))).reason).toBe(
        "schema",
      );
      expect((yield* Effect.flip(selfCheck(grantRow({ outcome: "maybe" })))).reason).toBe("schema");
    }),
  );

  it("hashes to 64 hex, or 64 zeros for no value", () => {
    expect(hash64("")).toBe("0".repeat(64));
    expect(hash64("x")).toMatch(/^[0-9a-f]{64}$/);
    expect(keep("Some Thing!")).toBe("other");
    expect(hostSlug("Box_01.tail.example")).toBe("box-01");
  });

  it.effect("writes compact sorted JSON with no journald prefix, mode 0600", () =>
    Effect.gen(function* () {
      const path = join(mkdtempSync(join(tmpdir(), "oc-sbx-tel-")), "events.jsonl");
      yield* emit(grantRow({ outcome: "error", error_type: "MountError" }), path);
      const line = readFileSync(path, "utf8").trim();
      expect(line.startsWith("{")).toBe(true);
      expect(line).not.toContain("<3>");
      expect(Object.keys(JSON.parse(line))).toEqual(Object.keys(JSON.parse(line)).toSorted());
      expect(statSync(path).mode & 0o777).toBe(0o600);
      expect(journalLine(JSON.parse(line))).toBe(`<3>${line}`);
      expect(journalLine(grantRow())).not.toContain("<3>");
    }),
  );

  it("prints failures only on opt-in and keeps the journal prefix off disk", () => {
    const dir = mkdtempSync(join(tmpdir(), "oc-sbx-journal-"));
    const row = grantRow({ outcome: "error", error_type: "MountError" });
    const line = JSON.stringify(row, Object.keys(row).toSorted()) + "\n";
    try {
      for (const flag of ["0", "1"]) {
        const path = join(dir, flag);
        const result = Bun.spawnSync(
          [
            "bun",
            "-e",
            `
          import { Effect } from "effect";
          import { emit } from "./src/telemetry";
          await Effect.runPromise(emit(await Bun.stdin.json(), process.argv[1]));
        `,
            path,
          ],
          {
            env: { ...process.env, OC_SANDBOX_EVENTS_STDOUT: flag },
            stdin: Buffer.from(JSON.stringify(row)),
          },
        );
        expect(result.exitCode, result.stderr.toString()).toBe(0);
        expect(readFileSync(path, "utf8")).toBe(line);
        expect(result.stdout.toString()).toBe(flag === "1" ? `<3>${line}` : "");
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it.effect("emits one event per run, with the outcome taken from the exit", () =>
    Effect.gen(function* () {
      const path = join(mkdtempSync(join(tmpdir(), "oc-sbx-tel-")), "events.jsonl");
      const base = { removed_count: 0, freed_bytes: 0 };
      yield* withWideEvent("sandbox.gc", base, (f) => Effect.sync(() => (f.removed_count = 2)), {
        path,
      });
      yield* Effect.flip(
        withWideEvent("sandbox.gc", base, () => Effect.fail({ _tag: "SandboxTimeout" }), { path }),
      );
      yield* Effect.flip(
        withWideEvent("sandbox.gc", base, () => Effect.fail(new Error("boom")), { path }),
      );
      yield* withWideEvent(
        "sandbox.gc",
        base,
        (f) => Effect.sync(() => ((f as Record<string, unknown>)["outcome"] = "killed")),
        { path },
      );
      const rows = readFileSync(path, "utf8")
        .trim()
        .split("\n")
        .map((l) => JSON.parse(l) as Record<string, unknown>);
      expect(rows.map((r) => r["outcome"])).toEqual(["success", "timeout", "error", "killed"]);
      expect(rows[0]?.["removed_count"]).toBe(2);
      expect(rows[1]?.["error_type"]).toBe("SandboxTimeout");
      expect(rows.every((r) => /^[0-9a-f]{32}$/.test(String(r["run_id"])))).toBe(true);
    }),
  );
});

describe("Prometheus textfile", () => {
  it("drops measured gauges when the probe failed", () => {
    const ok = renderProm("doctor", {
      success: true,
      gauges: { doctor_bwrap_ok: 1 },
      timestampSeconds: 10,
    });
    expect(ok).toContain("sc_oc_sandbox_doctor_success 1");
    expect(ok).toContain("sc_oc_sandbox_doctor_bwrap_ok 1");
    expect(ok).toContain("sc_oc_sandbox_doctor_timestamp_seconds 10");
    expect(ok).not.toContain("collector");
    const failed = renderProm("doctor", {
      success: false,
      gauges: { doctor_bwrap_ok: 1 },
      timestampSeconds: 10,
    });
    expect(failed).toContain("sc_oc_sandbox_doctor_success 0");
    expect(failed).not.toContain("doctor_bwrap_ok");
    expect(failed).toContain("sc_oc_sandbox_doctor_timestamp_seconds");
  });

  it("skips invalid metric names", () => {
    expect(renderProm("gc", { success: true, gauges: { "Bad-Name": 1 } })).not.toContain(
      "Bad-Name",
    );
  });

  it.effect("writes the file atomically", () =>
    Effect.gen(function* () {
      const dir = mkdtempSync(join(tmpdir(), "oc-sbx-prom-"));
      yield* writeProm("gc", { success: true, gauges: { gc_removed: 3 } }, dir);
      expect(readFileSync(join(dir, "sc_oc_sandbox_gc.prom"), "utf8")).toContain(
        "sc_oc_sandbox_gc_removed 3",
      );
    }),
  );
});
