import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// Every test worker gets its own state home, so tests never touch the real one.
const root = mkdtempSync(join(tmpdir(), "oc-sandbox-test-"));
process.env["XDG_STATE_HOME"] = join(root, "state");
process.env["OC_SANDBOX_TEXTFILE_DIR"] = join(root, "metrics");
delete process.env["OC_SANDBOX_EVENTS_STDOUT"];
delete process.env["OC_SANDBOX_DENY_PATHS"];
