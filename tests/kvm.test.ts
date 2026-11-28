// The KVM runner: argv builders, preflight, manifest, teardown and the supervisor's refusals.
// Nothing here boots a guest: no image ships with the repo. `qemu-img` tests skip without it.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "@effect/vitest";
import { Effect, Schema } from "effect";

import { doctor } from "../src/cli";
import { MountError, mount, umount } from "../src/live-mounts";
import type { RunnerInput } from "../src/runners/common";
import {
  KERNEL_APPEND,
  type KvmPlan,
  type KvmProbe,
  bootManifest,
  bridgeArgs,
  kvmExitCode,
  kvmIdentity,
  kvmOverlayArgs,
  kvmPlan,
  kvmPreflight,
  prepareKvm,
  qemuArgs,
  removeOverlay,
  resolveKvm,
  terminate,
  virtiofsdArgs,
} from "../src/runners/kvm";
import { SandboxSpec } from "../src/spec";
import { SupervisorError, up } from "../src/supervisor";
import { execOk, sandboxPaths } from "../src/util";

const hasQemuImg = Bun.which("qemu-img") !== null;
const kvmUsable = (() => {
  try {
    return Bun.spawnSync(["sh", "-c", "test -r /dev/kvm && test -w /dev/kvm"]).exitCode === 0;
  } catch {
    return false;
  }
})();

/** A decoded spec. A field set to `undefined` is left out, as TOML would leave it out. */
const spec = (fields: Record<string, unknown> = {}) =>
  Schema.decodeUnknownSync(SandboxSpec)(
    Object.fromEntries(
      Object.entries({
        name: "unit",
        tier: "kvm",
        kvm: { image: "/images/base.qcow2" },
        ...fields,
      }).filter(([, value]) => value !== undefined),
    ),
  );

const upError = (fields: Record<string, unknown>, baseDir: string) =>
  Effect.flip(up({ spec: spec(fields), baseDir, id: `kvm-refuse-${Date.now()}` }));

const tmp = () => mkdtempSync(join(tmpdir(), "oc-sbx-kvm-"));

const inputFor = (
  fields: Record<string, unknown> = {},
  extra: Partial<RunnerInput> = {},
): RunnerInput => ({
  id: "unit-1",
  spec: spec(fields),
  paths: sandboxPaths("unit-1"),
  workspaceTarget: "/home/user/app",
  workspaceSource: "/state/workspaces/unit-1",
  home: "/home/user",
  uid: 1000,
  gid: 1000,
  ...extra,
});

const noVirtiofsd: Pick<KvmProbe, "which" | "exists"> = {
  which: () => undefined,
  exists: () => false,
};
const withVirtiofsd: Pick<KvmProbe, "which" | "exists"> = {
  which: (name) => (name === "virtiofsd" ? "/usr/bin/virtiofsd" : undefined),
  exists: () => true,
};

const planFor = (
  input: RunnerInput,
  probe: Pick<KvmProbe, "which" | "exists"> = withVirtiofsd,
): KvmPlan => {
  const config = resolveKvm(input.spec, "/specs");
  if (config === undefined) throw new Error("no kvm config");
  return kvmPlan(input, config, "nonce-1", probe);
};

/** Every value that follows `flag`, in order. */
const valuesOf = (args: ReadonlyArray<string>, flag: string) =>
  args.flatMap((arg, i) => (arg === flag ? [args[i + 1] ?? ""] : []));

describe("kvm overlay and virtiofsd argv", () => {
  it("creates a qcow2 overlay on top of the base and never names the base as output", () => {
    expect(kvmOverlayArgs("/images/base.qcow2", "/run/x/disk.qcow2")).toEqual([
      "qemu-img",
      "create",
      "-f",
      "qcow2",
      "-F",
      "qcow2",
      "-b",
      "/images/base.qcow2",
      "/run/x/disk.qcow2",
    ]);
    expect(kvmOverlayArgs("/images/base.raw", "/run/x/disk.qcow2")).toContain("raw");
    expect(kvmOverlayArgs("/images/base.img", "/o").slice(4, 6)).toEqual(["-F", "raw"]);
  });

  it("exports one directory per virtiofsd, read-only on request", () => {
    const rw = virtiofsdArgs("/usr/lib/virtiofsd", "/run/x/ws.sock", {
      source: "/state/ws",
      mode: "rw",
    });
    expect(rw).toEqual([
      "/usr/lib/virtiofsd",
      "--socket-path=/run/x/ws.sock",
      "--shared-dir=/state/ws",
      "--sandbox=namespace",
      "--cache=auto",
    ]);
    const ro = virtiofsdArgs("virtiofsd", "/s", { source: "/d", mode: "ro" });
    expect(ro).toContain("--readonly");
    expect(ro).toContain("--sandbox=namespace");
  });

  it.skipIf(!hasQemuImg)("makes a real overlay that leaves the base image untouched", () =>
    Effect.runPromise(
      Effect.gen(function* () {
        const dir = tmp();
        const base = join(dir, "base.qcow2");
        yield* execOk(["qemu-img", "create", "-f", "qcow2", base, "8M"]);
        const digest = () => createHash("sha256").update(readFileSync(base)).digest("hex");
        const before = digest();
        const overlay = join(dir, "disk.qcow2");
        yield* execOk(kvmOverlayArgs(base, overlay));
        const info = yield* execOk(["qemu-img", "info", "--output=json", overlay]);
        const parsed = JSON.parse(info.stdout) as Record<string, unknown>;
        expect(parsed["backing-filename"]).toBe(base);
        expect(parsed["format"]).toBe("qcow2");
        expect(digest()).toBe(before);
        yield* removeOverlay({ overlay });
        expect(existsSync(overlay)).toBe(false);
        expect(digest()).toBe(before);
      }),
    ),
  );
});

describe("qemuArgs", () => {
  it("boots KVM with limits, an overlay disk and no network, display or default devices", () => {
    const input = inputFor({ kvm: { image: "/images/base.qcow2", vcpus: 3, memory_mb: 1536 } });
    const plan = planFor(input);
    const args = qemuArgs(input, plan);
    expect(args[0]).toBe("qemu-system-x86_64");
    expect(args).toContain("-enable-kvm");
    expect(valuesOf(args, "-cpu")).toEqual(["host"]);
    expect(valuesOf(args, "-m")).toEqual(["1536M"]);
    expect(valuesOf(args, "-smp")).toEqual(["3"]);
    expect(args).toContain("-nodefaults");
    expect(args).toContain("-nographic");
    expect(args).toContain("-no-reboot");
    const net = args.indexOf("-net");
    expect(args.slice(net, net + 2)).toEqual(["-net", "none"]);
    for (const flag of ["-netdev", "-nic", "-display", "-vnc", "-usb", "-S"]) {
      expect(args).not.toContain(flag);
    }
    expect(args.join(" ")).not.toMatch(/virtio-net|e1000|user,|hostfwd|guestfwd/);
    // The only disk is the per-sandbox overlay, never the base image.
    const drive = valuesOf(args, "-drive");
    expect(drive).toHaveLength(1);
    expect(drive[0]).toContain(`file=${join(input.paths.root, "disk.qcow2")},`);
    expect(drive[0]).toContain("format=qcow2");
    expect(args.join(" ")).not.toContain("/images/base.qcow2");
    expect(args.join(" ")).toContain("vhost-vsock-pci,guest-cid=");
    expect(valuesOf(args, "-fw_cfg")).toEqual([
      `name=opt/oc-sandbox/boot.json,file=${join(input.paths.root, "kvm", "boot.json")}`,
    ]);
  });

  it("shares memory with vhost-user so virtiofs works, and uses a socket per share", () => {
    const input = inputFor({}, { hostObjects: "/repo/.git/objects" });
    const args = qemuArgs(input, planFor(input));
    expect(valuesOf(args, "-object")[0]).toBe("memory-backend-memfd,id=mem,size=4096M,share=on");
    expect(valuesOf(args, "-numa")).toEqual(["node,memdev=mem"]);
    const chardevs = valuesOf(args, "-chardev");
    expect(chardevs).toContain("stdio,id=con0,signal=off");
    for (const tag of ["ws", "out", "cfg", "host"]) {
      expect(chardevs).toContain(
        `socket,id=char-${tag},path=${join(input.paths.root, "kvm", `virtiofs-${tag}.sock`)}`,
      );
      expect(valuesOf(args, "-device")).toContain(
        `vhost-user-fs-pci,chardev=char-${tag},tag=${tag}`,
      );
    }
    expect(args).not.toContain("-fsdev");
  });

  it("falls back to QEMU 9p, read-only where the share is, when virtiofsd is missing", () => {
    const input = inputFor({}, { hostObjects: "/repo/.git/objects" });
    const plan = planFor(input, noVirtiofsd);
    expect(plan.virtiofsd).toBeUndefined();
    const args = qemuArgs(input, plan);
    const fsdev = valuesOf(args, "-fsdev");
    expect(fsdev).toHaveLength(4);
    expect(fsdev.filter((value) => value.includes("readonly=on"))).toHaveLength(2);
    expect(fsdev[0]).toBe("local,id=fs-ws,path=/state/workspaces/unit-1,security_model=none");
    expect(valuesOf(args, "-device")).toContain("virtio-9p-pci,fsdev=fs-ws,mount_tag=ws");
    expect(args.join(" ")).not.toContain("vhost-user-fs-pci");
    expect(bootManifest(input, plan).fs).toBe("9p");
  });

  it("direct-boots a kernel and initrd only when the spec names them", () => {
    const plain = inputFor();
    expect(qemuArgs(plain, planFor(plain))).not.toContain("-kernel");
    const direct = inputFor({
      kvm: { image: "/images/base.qcow2", kernel: "vmlinuz", initrd: "/boot/initrd.img" },
    });
    const config = resolveKvm(direct.spec, "/specs");
    expect(config?.kernel).toBe("/specs/vmlinuz");
    const args = qemuArgs(direct, planFor(direct));
    expect(valuesOf(args, "-kernel")).toEqual(["/specs/vmlinuz"]);
    expect(valuesOf(args, "-initrd")).toEqual(["/boot/initrd.img"]);
    expect(valuesOf(args, "-append")).toEqual([KERNEL_APPEND]);
  });

  it("leaks no host environment, credential or home path into argv or the manifest", () => {
    const secrets = {
      AWS_SECRET_ACCESS_KEY: "aws-secret-value-1",
      GITHUB_TOKEN: "gh-token-value-2",
      SSH_AUTH_SOCK: "/run/user/1000/ssh-agent-3",
      ANTHROPIC_API_KEY: "sk-ant-value-4",
    };
    const saved = Object.fromEntries(Object.keys(secrets).map((k) => [k, process.env[k]]));
    Object.assign(process.env, secrets);
    try {
      const input = inputFor({
        env: { GITHUB_TOKEN: "spec-token-value-5", SAFE_FLAG: "1" },
      });
      const plan = planFor(input);
      const everything = JSON.stringify([qemuArgs(input, plan), bootManifest(input, plan)]);
      for (const value of [...Object.values(secrets), "spec-token-value-5"]) {
        expect(everything).not.toContain(value);
      }
      expect(everything).not.toMatch(/\.ssh|\.gnupg|\.aws|\.config\/gh|\.claude/);
      expect(bootManifest(input, plan).env["SAFE_FLAG"]).toBe("1");
      expect(Object.keys(bootManifest(input, plan).env)).not.toContain("GITHUB_TOKEN");
    } finally {
      for (const [key, value] of Object.entries(saved)) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    }
  });
});

describe("kvm bridges, manifest and identity", () => {
  it("bridges the plane sockets over vsock and the control socket back into the guest", () => {
    const input = inputFor();
    const plan = planFor(input);
    const bridges = bridgeArgs(input, plan);
    expect(bridges).toHaveLength(5);
    const { sockDir, guestDir } = input.paths;
    for (const [i, name] of (["shim", "llm", "egress", "mcp"] as const).entries()) {
      expect(bridges[i]).toEqual([
        "socat",
        `VSOCK-LISTEN:${plan.ports[name]},fork,reuseaddr`,
        `UNIX-CONNECT:${join(sockDir, `${name}.sock`)}`,
      ]);
    }
    expect(bridges[4]).toEqual([
      "socat",
      `UNIX-LISTEN:${join(guestDir, "control.sock")},fork,mode=0600,unlink-early`,
      `VSOCK-CONNECT:${plan.cid}:${plan.ports.control}`,
    ]);
  });

  it("writes a manifest that gives the guest its command, shares and ports", () => {
    const input = inputFor(
      { command: ["opencode", "serve"] },
      { command: ["sh", "-c", "true"], hostObjects: "/repo/.git/objects" },
    );
    const plan = planFor(input);
    const manifest = bootManifest(input, plan);
    expect(manifest.command).toEqual([
      "/run/oc-sandbox/bin/oc-sandbox-guest",
      "--sock-dir",
      "/run/oc-sandbox/sock",
      "--guest-dir",
      "/run/oc-sandbox/guest",
      "--",
      "sh",
      "-c",
      "true",
    ]);
    expect(manifest.fs).toBe("virtiofs");
    expect(manifest.workdir).toBe("/home/user/app");
    expect(manifest.mounts).toEqual([
      { tag: "ws", target: "/home/user/app", mode: "rw" },
      { tag: "out", target: "/out", mode: "rw" },
      { tag: "cfg", target: "/run/oc-sandbox/cfg", mode: "ro" },
      { tag: "host", target: "/run/oc-sandbox/host-objects", mode: "ro" },
    ]);
    expect(manifest.env["OPENCODE_CONFIG"]).toBe("/run/oc-sandbox/cfg/opencode.json");
    expect(manifest.env["HTTPS_PROXY"]).toBe("http://127.0.0.1:18128");
    expect(manifest.vsock).toMatchObject({
      host_cid: 2,
      guest_cid: plan.cid,
      ports: { shim: plan.ports.shim, llm: plan.ports.llm },
    });
    expect(manifest.vsock.ports).not.toHaveProperty("control");
  });

  it("K1: the guest listens on the vsock port the host bridge dials", () => {
    const input = inputFor();
    const plan = planFor(input);
    const manifest = bootManifest(input, plan);
    expect(manifest.vsock.control_port).toBe(plan.ports.control);
    expect(manifest.vsock.control_port).not.toBe(4096);
    const control = bridgeArgs(input, plan)[4];
    expect(control?.at(-1)).toBe(`VSOCK-CONNECT:${plan.cid}:${manifest.vsock.control_port}`);
  });

  it("K2: the host object store is mounted away from the workspace's own .git/objects", () => {
    const input = inputFor({}, { hostObjects: "/home/user/app/.git/objects" });
    const plan = planFor(input);
    const host = plan.shares.find((share) => share.tag === "host");
    expect(host).toMatchObject({
      source: "/home/user/app/.git/objects",
      target: "/run/oc-sandbox/host-objects",
      mode: "ro",
    });
    expect(plan.shares.map((share) => share.target)).not.toContain(
      `${input.workspaceTarget}/.git/objects`,
    );
  });

  it("derives a distinct CID and unguessable vsock ports per sandbox", () => {
    const seen = new Set<number>();
    for (let i = 0; i < 200; i++) {
      const { cid, ports } = kvmIdentity(`nonce-${i}`);
      expect(cid).toBeGreaterThanOrEqual(3);
      expect(cid).toBeLessThan(2 ** 32 - 1);
      const all = Object.values(ports);
      expect(new Set(all).size).toBe(5);
      for (const port of all) {
        expect(port).toBeGreaterThanOrEqual(1024);
        expect(port).toBeLessThan(2 ** 32 - 1);
        seen.add(port);
      }
    }
    expect(seen.size).toBeGreaterThan(900);
    expect(kvmIdentity("same")).toEqual(kvmIdentity("same"));
  });

  it("maps isa-debug-exit codes so a QEMU failure never looks like success", () => {
    expect(kvmExitCode(0)).toBe(0); // guest powered off
    expect(kvmExitCode(1)).toBe(1); // QEMU itself failed
    expect(kvmExitCode(3)).toBe(0); // guest wrote 0 + 1
    expect(kvmExitCode(5)).toBe(1); // guest wrote 1 + 1
    expect(kvmExitCode(2 * 126 + 3)).toBe(126);
    expect(kvmExitCode(4)).toBe(4);
  });

  it.skipIf(!hasQemuImg)("prepares the overlay, cfg share and manifest on disk", () =>
    Effect.runPromise(
      Effect.gen(function* () {
        const dir = tmp();
        const base = join(dir, "base.qcow2");
        yield* execOk(["qemu-img", "create", "-f", "qcow2", base, "8M"]);
        const root = join(dir, "run");
        mkdirSync(root, { recursive: true });
        const paths = { ...sandboxPaths("unit-2"), root, config: join(root, "opencode.json") };
        writeFileSync(paths.config, '{"autoupdate":false}\n');
        const input: RunnerInput = {
          ...inputFor({ kvm: { image: base } }),
          id: "unit-2",
          paths,
        };
        const plan = planFor(input);
        yield* prepareKvm(input, plan);
        expect(existsSync(plan.overlay)).toBe(true);
        expect(plan.overlay).toBe(join(root, "disk.qcow2"));
        expect(readFileSync(join(plan.cfgDir, "opencode.json"), "utf8")).toContain("autoupdate");
        const written = JSON.parse(readFileSync(plan.manifest, "utf8")) as Record<string, unknown>;
        expect(written["id"]).toBe("unit-2");
        expect(written["version"]).toBe(1);
        const failure = yield* Effect.flip(
          prepareKvm(input, { ...plan, config: { ...plan.config, image: join(dir, "missing") } }),
        );
        expect(failure.reason).toBe("overlay_failed");
      }),
    ),
  );
});

describe("kvm preflight", () => {
  const ready: KvmProbe = {
    exists: () => true,
    usable: () => true,
    which: (name) => `/usr/bin/${name}`,
  };
  const check = (fields: Record<string, unknown>, probe: Partial<KvmProbe> = {}) =>
    kvmPreflight(spec(fields), "/specs", { ...ready, ...probe });

  it("accepts a spec on a host that has everything", () => {
    expect(check({})).toBeUndefined();
  });

  it("refuses without [kvm].image or when the image, kernel or initrd is missing", () => {
    expect(check({ kvm: undefined })).toBe("kvm_image_missing");
    expect(check({ kvm: { vcpus: 2 } })).toBe("kvm_image_missing");
    expect(check({}, { exists: () => false })).toBe("kvm_image_not_found");
    expect(check({ kvm: { image: "/i", kernel: "/k" } }, { exists: (p) => p === "/i" })).toBe(
      "kvm_kernel_not_found",
    );
    expect(check({ kvm: { image: "/i", initrd: "/r" } }, { exists: (p) => p === "/i" })).toBe(
      "kvm_initrd_not_found",
    );
  });

  it("refuses without /dev/kvm or /dev/vhost-vsock", () => {
    expect(check({}, { usable: () => false })).toBe("kvm_device_unavailable");
    expect(check({}, { usable: (device) => device === "/dev/kvm" })).toBe(
      "vhost_vsock_unavailable",
    );
  });

  it("refuses without qemu, qemu-img or socat, and names the tool", () => {
    for (const tool of ["qemu-system-x86_64", "qemu-img", "socat"]) {
      expect(check({}, { which: (name) => (name === tool ? undefined : "/usr/bin/x") })).toBe(
        `kvm_tool_missing:${tool}`,
      );
    }
  });

  it("does not need virtiofsd, but an explicit path must exist", () => {
    expect(check({}, { which: (name) => (name === "virtiofsd" ? undefined : "/bin/x") })).toBe(
      undefined,
    );
    expect(
      check({ kvm: { image: "/i", virtiofsd: "/opt/virtiofsd" } }, { exists: (p) => p === "/i" }),
    ).toBe("kvm_virtiofsd_not_found");
  });

  it("refuses live-only features that a guest cannot honour", () => {
    expect(check({ mount: [{ host: "/x", as: "x" }] })).toBe("kvm_mounts_unsupported");
    expect(check({ ports: { inbound: [3000] } })).toBe("kvm_ports_unsupported");
    expect(check({ ports: { outbound: [3000] } })).toBe("kvm_ports_unsupported");
    expect(check({ gui: true })).toBe("kvm_gui_unsupported");
  });
});

describe("kvm teardown", () => {
  it("sends SIGTERM, then SIGKILL to a helper that ignores it", () =>
    Effect.runPromise(
      Effect.gen(function* () {
        const polite = Bun.spawn(["sleep", "30"], { stdout: "ignore", stderr: "ignore" });
        const stubborn = Bun.spawn(
          ["sh", "-c", "trap '' TERM; echo up; while :; do sleep 1; done"],
          {
            stdout: "pipe",
            stderr: "ignore",
          },
        );
        // Wait until the trap is installed.
        const reader = stubborn.stdout.getReader();
        yield* Effect.promise(() => reader.read());
        reader.releaseLock();
        const started = Date.now();
        yield* terminate([polite, stubborn], 300);
        expect(Date.now() - started).toBeGreaterThanOrEqual(250);
        expect(polite.signalCode).toBe("SIGTERM");
        expect(stubborn.signalCode).toBe("SIGKILL");
      }),
    ));

  it("returns at once when every helper already exited", () =>
    Effect.runPromise(
      Effect.gen(function* () {
        const done = Bun.spawn(["true"]);
        yield* Effect.promise(() => done.exited);
        const started = Date.now();
        yield* terminate([done], 5000);
        expect(Date.now() - started).toBeLessThan(1000);
      }),
    ));
});

describe("kvm live mounts and supervisor refusals", () => {
  it.effect("refuses every live mount and unmount with MountError unsupported", () =>
    Effect.gen(function* () {
      const dir = tmp();
      const live = join(dir, "live");
      mkdirSync(live);
      const mounted = yield* Effect.flip(mount({ kind: "kvm" }, live, dir, "docs", "ro"));
      expect(mounted).toBeInstanceOf(MountError);
      expect(mounted.reason).toBe("unsupported");
      const unmounted = yield* Effect.flip(umount({ kind: "kvm" }, live, "docs"));
      expect(unmounted.reason).toBe("unsupported");
      // Nothing was created on the way.
      expect(existsSync(join(live, "docs"))).toBe(false);
    }),
  );

  it.effect("fails cleanly, before any state exists, without [kvm].image", () =>
    Effect.gen(function* () {
      const error = yield* upError({ kvm: undefined }, tmp());
      expect(error).toBeInstanceOf(SupervisorError);
      expect(error).toMatchObject({ reason: "unsupported", detail: "kvm_image_missing" });
    }),
  );

  it.effect("fails cleanly when the base image does not exist", () =>
    Effect.gen(function* () {
      const dir = tmp();
      const error = yield* upError({ kvm: { image: "nope.qcow2" } }, dir);
      expect(error).toMatchObject({ reason: "unsupported", detail: "kvm_image_not_found" });
    }),
  );

  it.effect("fails cleanly when the spec asks for a live mount a guest cannot have", () =>
    Effect.gen(function* () {
      const dir = tmp();
      writeFileSync(join(dir, "base.qcow2"), "");
      const error = yield* upError(
        { kvm: { image: "base.qcow2" }, mount: [{ host: "docs", as: "docs" }] },
        dir,
      );
      expect(error).toMatchObject({ reason: "unsupported", detail: "kvm_mounts_unsupported" });
    }),
  );

  it.skipIf(kvmUsable)("fails cleanly when /dev/kvm is not usable", () =>
    Effect.runPromise(
      Effect.gen(function* () {
        const dir = tmp();
        writeFileSync(join(dir, "base.qcow2"), "");
        const error = yield* upError({ kvm: { image: "base.qcow2" } }, dir);
        expect(error).toMatchObject({ reason: "unsupported", detail: "kvm_device_unavailable" });
      }),
    ),
  );

  it.effect("leaves no sandbox directory behind when it refuses", () =>
    Effect.gen(function* () {
      const id = "kvm-no-state";
      const error = yield* Effect.flip(up({ spec: spec({ kvm: undefined }), baseDir: tmp(), id }));
      expect(error).toMatchObject({ reason: "unsupported" });
      expect(existsSync(sandboxPaths(id).root)).toBe(false);
    }),
  );
});

describe("doctor", () => {
  it.effect("reports the optional KVM checks without requiring them", () =>
    Effect.gen(function* () {
      const result = yield* doctor;
      const byName = new Map(result.checks.map((check) => [check.name, check]));
      for (const name of ["kvm", "vhost_vsock", "qemu", "qemu-img", "virtiofsd", "socat"]) {
        const check = byName.get(name);
        expect(check, name).toBeDefined();
        expect(check?.required).toBe(false);
      }
      expect(byName.get("qemu")?.ok).toBe(Bun.which("qemu-system-x86_64") !== null);
      expect(byName.get("qemu-img")?.ok).toBe(Bun.which("qemu-img") !== null);
    }),
  );
});
