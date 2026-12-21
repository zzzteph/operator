// The recon-spiral guard: when a run keeps cataloguing endpoints but confirms nothing, operator
// must steer it from enumerating back to exploiting a concrete app. Drives the real eventHandler
// with synthetic tool calls. Run: OPERATOR_DB=<scratch>/x.db bun run test/recon-guard.ts
import { eventHandler, RECON_CHECK, RECON_SPRAY } from "../src/orchestrator";
import * as store from "../src/store";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) { pass++; } else { fail++; console.log("FAIL:", name); } };

store.open();
const id = store.createSession({ title: "s", goalText: "g", scopeJson: JSON.stringify([]), configJson: "{}" });
store.setStatus(id, "running");

const ROOT = "root";
const steers: string[] = [];
const act = {
  reject() {}, cancelForm() {}, steer(_s: string, t: string) { steers.push(t); },
  resume() {}, allow() {}, briefChild() {},
};
const handle = eventHandler(id, ROOT, () => {}, act);

let seq = 0;
const call = () => handle({ type: "session.tool.called", data: { sessionID: ROOT, id: `t${seq}`, input: { n: seq++ } } });
const RECON_MSG = "Cataloguing the surface is not the job";

// Window 1: RECON_CHECK calls → the guard just samples a baseline (assets still 0), no steer.
for (let i = 0; i < RECON_CHECK; i++) call();
ok("no recon steer on the baseline window", !steers.some((t) => t.includes(RECON_MSG)));

// Now a burst of enumeration with nothing confirmed, then another window of calls.
store.recordAssets(id, Array.from({ length: RECON_SPRAY + 10 }, (_, i) => ({ kind: "endpoint", value: `https://h${i}.example.com/` })));
for (let i = 0; i < RECON_CHECK; i++) call();
ok("recon steer fires after a spray with no findings", steers.some((t) => t.includes(RECON_MSG)));
const reconSteers = steers.filter((t) => t.includes(RECON_MSG)).length;

// A confirmed finding means progress → a later spray must NOT nudge.
const hyp = store.createHypothesis(id, "idp auth bypass", "", 60);
store.updateHypothesis(hyp, "confirmed", "proven", 95);
store.recordFinding({ sessionId: id, hypothesisId: hyp, severity: "high", detail: "x", command: "curl x", output: "200 ok" });
store.recordAssets(id, Array.from({ length: RECON_SPRAY + 10 }, (_, i) => ({ kind: "endpoint", value: `https://g${i}.example.com/` })));
for (let i = 0; i < RECON_CHECK; i++) call();
ok("no further recon steer once something was confirmed", steers.filter((t) => t.includes(RECON_MSG)).length === reconSteers);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
