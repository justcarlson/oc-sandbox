import { describe, expect, it } from "@effect/vitest";
import { Effect } from "effect";

import { parseSpec, runnerFor, wideEventKeys } from "../src/spec";
import { parseTtl } from "../src/util";

const of = (toml: string) => parseSpec(`name = "r"\n${toml}`).pipe(Effect.map(runnerFor));

describe("spec", () => {
  it.effect("fills defaults for a minimal spec", () =>
    Effect.gen(function* () {
      const spec = yield* parseSpec('name = "demo"\n');
      expect(spec.workspace).toBe(".");
      expect(spec.t3_mcp).toBe("none");
      expect(spec.airlock).toBe(true);
      expect(spec.mount).toEqual([]);
      expect(spec.egress.domains).toEqual([]);
      expect(spec.command[0]).toBe("opencode");
      expect(runnerFor(spec)).toBe("bwrap");
    }),
  );

  it.effect("decodes mounts, ports, limits and an image", () =>
    Effect.gen(function* () {
      const spec = yield* parseSpec(`
name = "full"
t3_mcp = "allowlist"
[[mount]]
host = "./docs"
as = "docs"
[ports]
inbound = [3000]
[limits]
memory = "2G"
cpu_percent = 200
[image]
packages = ["ripgrep"]
`);
      expect(spec.mount).toEqual([{ host: "./docs", as: "docs", mode: "ro" }]);
      expect(spec.ports.inbound).toEqual([3000]);
      expect(spec.limits?.memory).toBe("2G");
      expect(runnerFor(spec)).toBe("podman");
    }),
  );

  it.effect("decodes [kvm] with defaults and explicit values", () =>
    Effect.gen(function* () {
      const minimal = yield* parseSpec('name = "vm"\ntier = "kvm"\n[kvm]\nimage = "base.qcow2"\n');
      expect(minimal.tier).toBe("kvm");
      expect(minimal.kvm).toEqual({ image: "base.qcow2", vcpus: 2, memory_mb: 4096 });
      const full = yield* parseSpec(`
name = "vm"
tier = "kvm"
[kvm]
image = "/images/base.qcow2"
vcpus = 4
memory_mb = 8192
kernel = "/boot/vmlinuz"
initrd = "/boot/initrd.img"
virtiofsd = "/usr/lib/virtiofsd"
`);
      expect(full.kvm).toEqual({
        image: "/images/base.qcow2",
        vcpus: 4,
        memory_mb: 8192,
        kernel: "/boot/vmlinuz",
        initrd: "/boot/initrd.img",
        virtiofsd: "/usr/lib/virtiofsd",
      });
      // The section alone is valid: the supervisor, not the schema, demands an image.
      const bare = yield* parseSpec('name = "vm"\ntier = "kvm"\n[kvm]\n');
      expect(bare.kvm?.image).toBeUndefined();
      const none = yield* parseSpec('name = "vm"\n');
      expect(none.tier).toBeUndefined();
      expect(none.kvm).toBeUndefined();
    }),
  );

  it.effect("rejects an unknown tier and out-of-range [kvm] limits", () =>
    Effect.gen(function* () {
      for (const text of [
        'name = "ok"\ntier = "xen"',
        'name = "ok"\n[kvm]\nvcpus = 0',
        'name = "ok"\n[kvm]\nvcpus = 1.5',
        'name = "ok"\n[kvm]\nmemory_mb = 16',
        'name = "ok"\n[kvm]\nimage = 7',
      ]) {
        const error = yield* Effect.flip(parseSpec(text));
        expect(error.reason).toBe("schema_invalid");
      }
    }),
  );

  it.effect(
    "picks the runner: an explicit tier wins, else Podman for image or GUI, else bwrap",
    () =>
      Effect.gen(function* () {
        expect(yield* of("")).toBe("bwrap");
        expect(yield* of("gui = true")).toBe("podman");
        expect(yield* of("[image]\npackages = []")).toBe("podman");
        expect(yield* of('tier = "kvm"')).toBe("kvm");
        expect(yield* of('tier = "kvm"\ngui = true\n[image]\npackages = []')).toBe("kvm");
        expect(yield* of('tier = "bwrap"\n[image]\npackages = []')).toBe("bwrap");
        expect(yield* of('tier = "podman"')).toBe("podman");
        // [kvm] alone never switches the tier on.
        expect(yield* of('[kvm]\nimage = "base.qcow2"')).toBe("bwrap");
      }),
  );

  it.effect("rejects bad names, mount names and ports", () =>
    Effect.gen(function* () {
      for (const text of [
        'name = "Bad Name"',
        'name = "ok"\n[[mount]]\nhost = "/x"\nas = "../escape"',
        'name = "ok"\n[ports]\ninbound = [70000]',
        'name = "ok"\nt3_mcp = "everything"',
      ]) {
        const error = yield* Effect.flip(parseSpec(text));
        expect(error.reason).toBe("schema_invalid");
      }
      const toml = yield* Effect.flip(parseSpec("name = "));
      expect(toml.reason).toBe("toml_invalid");
    }),
  );

  it("keeps the exact wide-event key sets", () => {
    expect(wideEventKeys["sandbox.grant"]).toEqual([
      "action",
      "duration_ms",
      "error_type",
      "event",
      "event_version",
      "grant_id",
      "grant_kind",
      "host",
      "mode",
      "outcome",
      "release",
      "run_id",
      "sensitive_override",
      "started_at",
      "target_hash",
      "ttl_seconds",
    ]);
    expect(wideEventKeys["sandbox.gc"]).toContain("freed_bytes");
    expect(wideEventKeys["sandbox.land"]).toContain("land_result");
    expect(wideEventKeys["sandbox.run"]).toHaveLength(21);
  });

  it("parses TTLs", () => {
    expect(parseTtl("30s")).toBe(30_000);
    expect(parseTtl("10m")).toBe(600_000);
    expect(parseTtl("2h")).toBe(7_200_000);
    expect(parseTtl("250")).toBe(250);
    expect(parseTtl("soon")).toBeUndefined();
  });
});
