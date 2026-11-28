// One contender in the slot lease race: wait for the start time, try once, report, then hold.
import { Effect } from "effect";

import { acquireLease } from "../../src/slot-proxy";

const startAt = Number(process.env["RACE_START_AT"]);
while (Date.now() < startAt) {
  // Spin so every contender calls link(2) at nearly the same moment.
}
const result = await Effect.runPromise(
  Effect.result(
    acquireLease({
      slot: "opencode-sbx-7",
      sandbox_id: `race-${process.pid}`,
      pid: process.pid,
      control_socket: "/nonexistent/control.sock",
      host_socket: "/nonexistent/host.sock",
      t3_mcp: "none",
      leased_at: new Date().toISOString(),
    }),
  ),
);
process.stdout.write(result._tag === "Success" ? "won\n" : "busy\n");
await Bun.sleep(1500);
