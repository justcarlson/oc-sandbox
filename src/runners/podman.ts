import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";

import { Effect } from "effect";

import type { ImageSpec, SandboxSpec } from "../spec";
import { exec, execOk, sha256 } from "../util";
import { GUEST, guestPrefix, type RunnerInput, sandboxEnv } from "./common";

const DEFAULT_IMAGE: ImageSpec = {
  base: "docker.io/library/debian:bookworm-slim",
  packages: [],
  run: [],
};

const shellQuote = (value: string) => `'${value.replaceAll("'", `'\\''`)}'`;

/** The Containerfile for an `[image]` spec. The guest shim needs glibc, so use a glibc base. */
export const containerfile = (spec: SandboxSpec): string => {
  const image = spec.image ?? DEFAULT_IMAGE;
  const packages = [...image.packages, ...(spec.gui ? ["xvfb", "xauth"] : [])];
  const lines = [`FROM ${image.base}`];
  if (packages.length > 0) {
    const list = packages.map(shellQuote).join(" ");
    lines.push(
      "RUN if command -v apt-get >/dev/null; then " +
        `apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ${list} && rm -rf /var/lib/apt/lists/*; ` +
        `elif command -v dnf >/dev/null; then dnf install -y ${list} && dnf clean all; ` +
        `elif command -v pacman >/dev/null; then pacman -Sy --noconfirm ${list}; ` +
        "else echo 'no supported package manager' >&2; exit 1; fi",
    );
  }
  for (const step of image.run) lines.push(`RUN ${step}`);
  return `${lines.join("\n")}\n`;
};

/** Content-addressed tag: the SHA-256 of the rendered Containerfile. */
export const imageTag = (spec: SandboxSpec) =>
  `localhost/oc-sandbox:${sha256(containerfile(spec)).slice(0, 16)}`;

/** Build the image once per content hash; later runs reuse the cached layers. */
export const ensureImage = (spec: SandboxSpec) =>
  Effect.gen(function* () {
    const image = spec.image ?? DEFAULT_IMAGE;
    if (image.packages.length === 0 && image.run.length === 0 && !spec.gui) return image.base;
    const tag = imageTag(spec);
    const exists = yield* exec(["podman", "image", "exists", tag]);
    if (exists.code === 0) return tag;
    const context = mkdtempSync(`${tmpdir()}/oc-sandbox-build-`);
    yield* Effect.ensuring(
      execOk(["podman", "build", "--pull=missing", "-t", tag, "-f", "-", context], {
        stdin: containerfile(spec),
      }),
      Effect.sync(() => rmSync(context, { recursive: true, force: true })),
    );
    return tag;
  });

/** Build the `podman run` argv. Pure, so tests can check it. */
export const podmanArgs = (input: RunnerInput, image: string): ReadonlyArray<string> => {
  const { paths, spec } = input;
  const args: Array<string> = [
    "podman",
    "run",
    "--rm",
    "--init",
    `--name=oc-sandbox-${input.id}`,
    "--network=none",
    "--userns=keep-id",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--read-only",
    "--hostname=oc-sandbox",
    "--tmpfs=/tmp:rw,nosuid,nodev",
    `--tmpfs=${input.home}:rw,nosuid,nodev,mode=0700`,
    `--volume=${input.workspaceSource}:${input.workspaceTarget}:rw`,
    `--volume=${paths.live}:${GUEST.live}:rslave`,
    `--volume=${paths.out}:${GUEST.out}:rw`,
    `--volume=${paths.sockDir}:${GUEST.sockDir}:ro`,
    `--volume=${paths.guestDir}:${GUEST.guestDir}:rw`,
    `--volume=${paths.config}:${GUEST.config}:ro`,
    `--workdir=${input.workspaceTarget}`,
  ];
  if (input.hostObjects !== undefined)
    args.push(`--volume=${input.hostObjects}:${GUEST.hostObjects}:ro`);
  if (input.guestBinary !== undefined)
    args.push(`--volume=${input.guestBinary}:${GUEST.guestBinary}:ro`);
  if (input.opencodeBinary !== undefined)
    args.push(`--volume=${input.opencodeBinary}:${GUEST.opencode}:ro`);
  if (spec.limits?.memory !== undefined) args.push(`--memory=${spec.limits.memory}`);
  if (spec.limits?.cpu_percent !== undefined) args.push(`--cpus=${spec.limits.cpu_percent / 100}`);
  if (spec.limits?.tasks !== undefined) args.push(`--pids-limit=${spec.limits.tasks}`);
  for (const [name, value] of Object.entries(sandboxEnv(input)))
    args.push(`--env=${name}=${value}`);
  if (spec.gui) args.push("--env=DISPLAY=:99");
  args.push(image, ...guestPrefix(input));
  const command = input.command ?? spec.command;
  args.push(...(spec.gui ? ["xvfb-run", "-a", ...command] : command));
  return args;
};
