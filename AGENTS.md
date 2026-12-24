# Agent notes

- **Public** Keep private hosts, tailnets, personal paths, emails and secrets out of commits. Use `/home/user` and `example.com` in examples.
- **Effect** Read `node_modules/effect/AGENTS.md` before writing Effect code. Check the installed source as needed. For UI, use `effect/ui` and read its `90_ui` guide when available.
- **Input** Decode untrusted data once at entry.
- **Recovery** Recover domain errors with `Effect.catch` or `Effect.catchTag`.
- **Grants** Give each capability a policy entry, a grant kind and a test that proves default denial.
- **Paths** Keep site-specific paths in `OC_SANDBOX_DENY_PATHS`. Ship only generic credential locations.
- **Events** Hash identifying paths, thread IDs and host targets with `hash64`.
- **Landing** Never run host Git index or worktree operations against sandbox-controlled `.git`.
- **Push** Run `bun run ci` before pushing.
