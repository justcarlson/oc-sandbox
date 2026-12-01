# Deterministic local gate: the same steps CI runs.
# Needs bun 1.4.5, gitleaks, and bubblewrap for the integration tests.

default: check

# Install from the lockfile, then run format, lint, types, tests, build smoke and secrets.
check:
    bun install --frozen-lockfile
    bun run ci
