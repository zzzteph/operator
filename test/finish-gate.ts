// The finish-gate: a run must not end while the agent's own hypotheses are still 'proposed'
// (untested). It gets sent back to close them; once none are open it finishes; and a stubborn
// agent is let through after FINISH_GATE_MAX pushes. Drives the real eventHandler.
//   OPERATOR_DB=<scratch>/x.db bun run test/finish-gate.ts
import { eventHandler, FINISH_GATE_MAX } from "../src/orchestrator";
import * as store from "../src/store";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) { pass++; } else { fail++; console.log("FAIL:", name); } };

store.open();
const ROOT = "root";

function harness(id: string) {
  const resumes: string[] = [];
  let ends = 0;
  const act = { reject() {}, cancelForm() {}, steer() {}, resume(_s: string, t: string) { resumes.push(t); }, allow() {}, briefChild() {} };
  const h = eventHandler(id, ROOT, () => { ends++; }, act);
  // One DONE turn in the real engine order: the agent does some work, then its final DONE arrives as a
  // message step (step.ended) BEFORE execution.succeeded — the step.ended empties the text buffer, so
  // this is exactly the sequence that used to make the run miss the DONE and loop on run.continue.
  const done = () => {
    h({ type: "session.tool.called", data: { sessionID: ROOT, id: "t" + Math.random(), input: {} } });
    h({ type: "session.tool.success", data: { sessionID: ROOT, id: "t", content: [] } });
    h({ type: "session.text.ended", data: { sessionID: ROOT, text: "DONE\nfinal summary" } });
    h({ type: "session.step.ended", data: { sessionID: ROOT } });
    h({ type: "session.execution.succeeded", data: { sessionID: ROOT } });
  };
  return { resumes, ends: () => ends, done };
}

// --- Scenario A: gate holds a DONE, then lets it through once the lead is closed ---
const a = store.createSession({ title: "a", goalText: "g", scopeJson: "[]", configJson: "{}" });
store.setStatus(a, "running");
const hypA = store.createHypothesis(a, "ASP.NET portal auth bypass", "", 40);
const HA = harness(a);

HA.done();
ok("A: DONE with an open lead does NOT finish", HA.ends() === 0 && store.getSession(a)?.status === "running");
ok("A: it was sent back to close the lead", HA.resumes.length === 1 && HA.resumes[0].includes("still open"));
ok("A: the nudge names the untested hypothesis", HA.resumes[0].includes("ASP.NET portal auth bypass"));

store.updateHypothesis(hypA, "refuted", "tested, no bypass", 10);
HA.done();
ok("A: once the lead is closed, DONE finishes", HA.ends() === 1 && store.getSession(a)?.status === "done");

// --- Scenario B: a stubborn agent that never closes its lead is let through after the cap ---
const b = store.createSession({ title: "b", goalText: "g", scopeJson: "[]", configJson: "{}" });
store.setStatus(b, "running");
store.createHypothesis(b, "never-closed lead", "", 50);
const HB = harness(b);

for (let i = 0; i < FINISH_GATE_MAX; i++) HB.done();
ok(`B: pushed back ${FINISH_GATE_MAX}× while still open`, HB.resumes.length === FINISH_GATE_MAX && HB.ends() === 0);
HB.done(); // one more — now over the cap
ok("B: let through after the cap even with a lead open", HB.ends() === 1 && store.getSession(b)?.status === "done");

// --- Scenario C: no open leads → DONE finishes immediately ---
const c = store.createSession({ title: "c", goalText: "g", scopeJson: "[]", configJson: "{}" });
store.setStatus(c, "running");
const HC = harness(c);
HC.done();
ok("C: DONE with no open leads finishes at once", HC.ends() === 1 && HC.resumes.length === 0 && store.getSession(c)?.status === "done");

// --- Scenario D: regression — a DONE delivered as a message step (the real engine order) must END
// the run, not be missed and answered with run.continue. Before the fix this looped: the agent said
// DONE many times and the run only stopped by luck. Here the FIRST DONE must finish, with no resume. ---
const dsess = store.createSession({ title: "d", goalText: "g", scopeJson: "[]", configJson: "{}" });
store.setStatus(dsess, "running");
const HD = harness(dsess);
HD.done(); // work, then DONE as a step.ended before execution.succeeded
ok("D: DONE-as-message-step finishes on the first try", HD.ends() === 1 && store.getSession(dsess)?.status === "done");
ok("D: it was NOT nudged to continue", HD.resumes.length === 0);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
