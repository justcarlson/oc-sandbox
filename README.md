# oc-sandbox

> **Deprecated:** This project is retired from active fleet use in favor of a dedicated low-trust
> [pingdotgg/t3os](https://github.com/pingdotgg/t3os) VM. The repository and git history remain
> intact as an archival reference.

Just-in-time sandboxes for [OpenCode](https://opencode.ai) agents on Linux.
Each sandbox starts with no network, no host home and no credentials. You
grant what it needs while it runs (a mount, a port, a domain, a model or an
MCP tool) and revoke it again, without a restart.

```text
host                                   sandbox (bwrap, rootless Podman or KVM)
-----------------------------------    ------------------------------------
oc-sandbox supervisor                  oc-sandbox-guest (relay)
  host.sock   <- CLI, T3 slot proxy      127.0.0.1:4096  <- control.sock
  llm.sock    -> model API gate          127.0.0.1:18080 -> llm.sock
  egress.sock -> CONNECT + DNS/IP guard  127.0.0.1:18128 -> egress.sock
  mcp.sock    -> default-deny MCP        127.0.0.1:18773 -> mcp.sock
  live/       -> rshared holder ns       /mnt/live/<name>  (live mounts)
  airlock     -> private .git copy       the workspace, at its host path
```

## Quick start

```sh
bun install
bun run src/cli.ts doctor          # check bwrap, user namespaces, cgroups, Podman, KVM
bun run src/cli.ts build-guest     # compile the in-sandbox relay

cd ~/projects/app
oc-sandbox up --id demo            # start from ./oc-sandbox.toml, or defaults
oc-sandbox mount demo ../docs --as docs --ttl 30m
oc-sandbox allow demo egress registry.npmjs.org
oc-sandbox allow demo tool_bin ~/bin/jq    # on the guest PATH as /mnt/live/bin/jq
oc-sandbox grants demo
oc-sandbox land demo               # fetch work into refs/sandbox/demo/*
oc-sandbox down demo
```

`oc-sandbox run -- <cmd>` runs one command in a fresh sandbox and returns its
exit code. Every command takes `--json`.

## Spec

```toml
# oc-sandbox.toml
name = "app"
workspace = "."
t3_mcp = "none" # or "allowlist"
airlock = true

[[mount]]
host = "../docs"
as = "docs" # /mnt/live/docs, read-only unless mode = "rw"

[egress]
domains = ["registry.npmjs.org", "*.githubusercontent.com"]

[llm]
upstream = "http://127.0.0.1:8317"
models = ["claude-sonnet-5-5"]

[limits]
memory = "4G"
cpu_percent = 200
```

Add `[image]` to build a rootless Podman image instead of using bwrap. Set
`tier = "bwrap" | "podman" | "kvm"` to pick the runner yourself; without it,
`[image]` or `gui = true` selects Podman, and anything else bwrap.

## KVM tier

`tier = "kvm"` runs the sandbox in a QEMU/KVM microVM, for work that must not
share a kernel with the host. It is opt-in, and the guest image is yours:
oc-sandbox ships none.

```toml
name = "vm"
tier = "kvm"

[kvm]
image = "images/base.qcow2" # required, qcow2 or raw
vcpus = 2 # default
memory_mb = 4096 # default
# kernel = "vmlinuz"        # optional direct boot, with initrd = "initrd.img"
# virtiofsd = "/usr/lib/virtiofsd"
```

- **Disk.** The base image is never written. Each sandbox gets a qcow2 overlay
  (`qemu-img create -b`) that `down` removes.
- **No NIC.** QEMU runs with `-nodefaults -nographic -net none`. The guest
  reaches the host only through vsock, over the same capability plane as
  bwrap and Podman: `llm`, `egress` and `mcp` sockets, the Git airlock and the
  `oc-sandbox-guest` relay are unchanged.
- **Shares.** The workspace, `/out` and the config directory go in through
  virtiofsd, with a virtio-9p fallback when `virtiofsd` is missing.
- **Live grants.** Egress, model and MCP grants work live: they are policy on
  host sockets. Live mounts, `tool_bin` and port grants do not. virtiofsd and
  9p export one tree and do not follow a mount made after they start, so the
  sandbox refuses them (`unsupported`). A spec with `[[mount]]`, `[ports]` or
  `gui = true` fails at start on this tier.
- **Teardown.** `down` sends SIGTERM to QEMU and its helpers, SIGKILL after
  5 s, then removes the overlay.
- **Limits.** The host vsock port space is shared by all VMs, so oc-sandbox
  picks a random CID and random ports per sandbox. This hides the bridges
  from other guests but is not a hard boundary.

The guest image needs Linux with virtio block, vsock, `qemu_fw_cfg` and
virtiofs or 9p, `socat`, `/run/oc-sandbox/bin/oc-sandbox-guest`, and an init
that reads `/sys/firmware/qemu_fw_cfg/by_name/opt/oc-sandbox/boot.json/raw`,
mounts the shares, bridges the vsock ports, runs the command and writes
`exit_code + 1` to the `isa-debug-exit` port. The manifest format is
documented in `src/runners/kvm.ts`.

Start fails with a clear error when `[kvm].image` is missing or absent, or
when `/dev/kvm` or `/dev/vhost-vsock` is not usable. `doctor` reports `kvm`,
`vhost_vsock`, `qemu`, `qemu-img`, `virtiofsd` and `socat` as optional checks.

## Guarantees

- **Deny by default.** Sensitive paths (SSH, GPG, cloud and agent
  credentials), sensitive ports (22, 3773, 4096, 8006), secret-shaped env
  names and sandbox-escaping MCP tools are refused, even when granted. Add
  local paths with `OC_SANDBOX_DENY_PATHS=~/private:/srv/secret`.
- **Egress** goes through an HTTP CONNECT proxy that checks the domain
  allowlist, resolves DNS on the host, refuses private, loopback, link-local,
  CGNAT and ULA addresses, and dials the address it checked.
- **Live mounts** use a holder user and mount namespace with an `rshared`
  `live/` directory. Read-only mounts are made read-only before they attach,
  so the sandbox can never remount them writable.
- **Airlock.** The sandbox works on a reflink copy with a private `.git`. The
  host lands work with `fetch` only, hooks off and fsck on, into
  `refs/sandbox/<id>/*`. Changes to CI workflows, agent config, `.envrc`,
  `.mcp.json`, submodules, Git hooks or escaping symlinks block the landing.

## T3 Code slots

`oc-sandbox slot-serve opencode-sbx-<N> serve --hostname=127.0.0.1 --port=<p>`
acts as the `opencode` binary for a T3 provider slot. It takes an atomic
lease on the slot, starts (or reuses) a sandbox from `./oc-sandbox.toml`, then
`OC_SANDBOX_DEFAULT_SPEC`, then defaults, and proxies T3 to the
sandbox OpenCode server with Basic auth (`OPENCODE_PASSWORD`), SSE keepalives
every 15 s and MCP registration gated by `t3_mcp`.

## Telemetry

Wide events (`sandbox.run`, `sandbox.grant`, `sandbox.land`, `sandbox.gc`)
go to `$XDG_STATE_HOME/oc-sandbox/telemetry/events.jsonl` as compact,
sorted-key JSON with fixed key sets. Paths and targets are SHA-256 hashed.
Set `OC_SANDBOX_EVENTS_STDOUT=1` to also print them, with a `<3>` prefix on
failures, for journald. `doctor` and `gc` write Prometheus textfiles (one `sc_oc_sandbox_<probe>.prom` each) to
`OC_SANDBOX_TEXTFILE_DIR`.

## Development

```sh
bun run ci    # format, lint, typecheck, tests, compile smoke, gitleaks
```

See [AGENTS.md](AGENTS.md) for code conventions. MIT licensed.
