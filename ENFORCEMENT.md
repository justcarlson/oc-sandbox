# Agent rule coverage

Each bold name in AGENTS.md identifies one rule. CI runs after push, so
security and pre-push instructions also stay visible to both clients.
Line numbers refer to the original [guide](https://github.com/justcarlson/oc-sandbox/blob/bdd3d40/AGENTS.md).

| Rule     | Class        | Enforcers                                                               |
| -------- | ------------ | ----------------------------------------------------------------------- |
| Public   | hook + prose | `.gitleaks.toml`                                                        |
| Effect   | judgment     | -                                                                       |
| Input    | hook + prose | `.oxlintrc.jsonc` `tests/plane.test.ts`                                 |
| Recovery | judgment     | -                                                                       |
| Grants   | hook + prose | `src/supervisor.ts` `tests/plane.test.ts` `tests/runner-common.test.ts` |
| Paths    | hook + prose | `src/security.ts` `tests/security.test.ts`                              |
| Events   | hook + prose | `src/spec.ts` `src/telemetry.ts` `tests/telemetry.test.ts`              |
| Landing  | hook + prose | `tests/airlock.test.ts`                                                 |
| Push     | hook + prose | `package.json` `.github/workflows/ci.yml`                               |

## Original claims

The rows above cover lines 3–5 (public examples), 10 and 12–14 (Effect
references and UI), 15–16 (recovery), 38 (push), 41–42 (input), 47–50
(grants and paths), 51–52 (identifiers) and 55–56 (landing).

- **restates code** L3 license, L24–34 module index, L38–41 CI steps,
  L42–43 integration prerequisites and L51 exact event keys.
- **enforceable** L9–11 TypeScript, Bun and aligned Effect pins, L15
  tagged errors, L17–18 runtime dependencies and Bun APIs, L53–54 JSONL
  formatting and journal output. See `scripts/check-policy.ts`,
  `scripts/check-errors.ts`, `.oxlintrc.jsonc` and `tests/telemetry.test.ts`.
