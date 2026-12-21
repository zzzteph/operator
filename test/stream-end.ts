// Tests for the engine event-stream end handling: an expected shutdown (operator closing the
// host after a run finishes) must stay quiet, while the engine dying under a live run must mark
// the session errored and free the slot. Run: OPERATOR_DB=<scratch>/x.db bun run test/stream-end.ts
import { streamEndAction, pumpEvents } from "../src/orchestrator";
import * as store from "../src/store";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) { pass++; } else { fail++; console.log("FAIL:", name); } };
const eq = (name: string, a: unknown, b: unknown) => ok(name + ` (got ${JSON.stringify(a)})`, JSON.stringify(a) === JSON.stringify(b));

// --- streamEndAction: the pure decision ---------------------------------------------------

// Expected close (we removed it from `running` before closing the host): stay silent, don't touch.
eq("expected close after success -> ignore",
  streamEndAction(true, { status: "done" }, "Transport: OpenCode host is closed"),
  { log: false, setError: false, release: false });

eq("expected close while running (Stop) -> ignore",
  streamEndAction(true, { status: "running" }, "Transport: OpenCode host is closed"),
  { log: false, setError: false, release: false });

// Unexpected close under a live run: mark errored + free.
eq("engine died mid-run -> error + release",
  streamEndAction(false, { status: "running" }, "boom"),
  { log: true, error: "engine stopped: boom", setError: true, release: true });

// Session deleted mid-run: just free the engine, no error to record.
eq("deleted mid-run -> release only",
  streamEndAction(false, null, "boom"),
  { log: false, setError: false, release: true });

// Stream catches up after the run already reached a terminal state: free, no error.
for (const st of ["done", "error", "stopped", "killed"]) {
  eq(`terminal (${st}) then stream ends -> release only`,
    streamEndAction(false, { status: st }, "boom"),
    { log: false, setError: false, release: true });
}

// --- pumpEvents: the benign close the user complained about --------------------------------
// With nothing in `running` for this id (as after release() tore it down), a thrown
// "host is closed" must NOT flip status and must NOT log a session.error.
store.open();
const sid = store.createSession({ title: "s", goalText: "g", scopeJson: JSON.stringify([]), configJson: "{}" });
store.setStatus(sid, "done");

async function* closedAfterDone(): AsyncGenerator<unknown> {
  // one real event first, then the host "closes" the way it does on teardown
  yield { type: "noop", data: {} };
  throw new Error("Transport: OpenCode host is closed");
}
await pumpEvents(sid, closedAfterDone(), () => {});

const after = store.getSession(sid);
ok("benign close leaves status 'done'", after?.status === "done");
const evs = store.eventsSince(sid, 0).map((e: any) => e.type);
ok("benign close logs no session.error", !evs.includes("session.error"));
ok("benign close logs no stream.error", !evs.includes("stream.error"));

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
