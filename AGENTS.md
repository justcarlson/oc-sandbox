# Agent notes

oc-sandbox is a public MIT repository. Never commit hostnames, tailnet names,
personal emails, user names in paths, tokens or keys. Tests and docs use
generic paths such as `/home/user` and `example.com`.

## Stack

- Bun 1.4.5, TypeScript, `effect@latest` (`effect`, `effect/cli`,
  `effect/ui*` for any UI, `@effect/platform-bun`, `@effect/vitest`).
  `package.json` pins exact, aligned versions.
- Before you write Effect code, read `node_modules/effect/AGENTS.md`
  completely. For UI, also read `node_modules/effect/ai-docs/src/90_ui/`.
  Search `node_modules/effect/src` when you need more.
- Errors are `Schema.TaggedError` classes with a `reason` literal. Recover
  with `Effect.catch` / `Effect.catchTag`.
- No runtime dependencies beyond Effect. Use Bun APIs (`Bun.spawn`,
  `Bun.listen`, `Bun.serve`, `fetch({ unix })`, `Bun.TOML`).

## Layout

| Path                                  | Role                                                                     |
| ------------------------------------- | ------------------------------------------------------------------------ |
| `src/spec.ts`                         | `oc-sandbox.toml` schema, grant and lease records, wide-event schemas    |
| `src/security.ts`                     | Sensitive paths, ports, env, MCP tool blocks, CIDR and DNS egress checks |
| `src/airlock.ts`                      | Workspace copy with a private `.git`, landing and tripwires              |
| `src/live-mounts.ts`                  | Holder namespace and live bind mounts (no restart, no FUSE)              |
| `src/socket-plane.ts`, `src/relay.ts` | Host UDS plane: LLM, egress CONNECT, MCP filter, ports                   |
| `src/guest-shim.ts`                   | The in-sandbox relay (`oc-sandbox-guest`)                                |
| `src/runners/`                        | bwrap, Podman and KVM (`kvm.ts`: QEMU, virtiofsd, vsock) argv builders   |
| `src/supervisor.ts`, `src/control.ts` | Sandbox lifecycle, live grants, `host.sock` control                      |
| `src/slot-proxy.ts`                   | T3 `opencode-sbx-<N>` slot: lease, auth proxy, SSE keepalive, MCP gate   |
| `src/telemetry.ts`                    | Wide events (`events.jsonl`) and Prometheus textfiles                    |
| `src/cli.ts`                          | The `oc-sandbox` command                                                 |

## Checks

Run `bun run ci` before you push. It runs format, type-aware
`oxlint --deny-warnings` (no unsafe casts, floating promises, nested ternaries
or empty catches), `tsgo --noEmit`, `knip` (unused exports and files), vitest
under Bun, a `bun build --compile` smoke and gitleaks. Parse untrusted input
once at the boundary; do not cast it. Integration tests in `tests/integration.test.ts` need bwrap and
unprivileged user namespaces; they skip as a suite when those are missing.

## Rules

- Deny by default. A new capability needs a policy entry, a grant kind and a
  test that the default refuses it.
- The sensitive-path list holds generic credential locations only. Local
  additions go in `OC_SANDBOX_DENY_PATHS`, not in source.
- Wide events keep the exact key sets in `src/spec.ts`. Hash any value that
  could identify a path, thread or host target (`hash64`).
- `events.jsonl` holds compact, sorted-key JSON. The journald `<3>` prefix is
  only for stdout with `OC_SANDBOX_EVENTS_STDOUT=1`.
- The host never runs index or worktree Git commands against a sandbox's
  `.git`; see `land` in `src/airlock.ts`.
