# oc-sandbox

Just-in-time sandboxes for [OpenCode](https://opencode.ai) agents on Linux.
Each sandbox starts with no network, no host home and no credentials. You
grant what it needs while it runs (a mount, a port, a domain, a model or an
MCP tool) and revoke it again, without a restart.

```text
host                                   sandbox (bwrap or rootless Podman)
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
bun run src/cli.ts doctor          # check bwrap, user namespaces, cgroups, Podman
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

Add `[image]` to build a rootless Podman image instead of using bwrap.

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
