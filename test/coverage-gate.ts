// The coverage gate: the finish-gate's bigger sibling. With a non-empty scope, a run must not end
// while the checklist has uncovered cells — it is sent to the next target/class instead. It pushes
// once toward the correlation pass, never traps (lets a no-progress run end after COVERAGE_STALL_MAX),
// and is skipped entirely when scope is empty. Drives the real eventHandler.
//   OPERATOR_DB=<scratch>/x.db bun run test/coverage-gate.ts
import { eventHandler, COVERAGE_STALL_MAX } from "../src/orchestrator";
import { RECON_KEYS, APP_KEYS, RECON_TARGET } from "../src/plan";
import * as store from "../src/store";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) { pass++; } else { fail++; console.log("FAIL:", name); } };

store.open();
const ROOT = "root";
const SCOPE = JSON.stringify([{ kind: "wildcard", value: "*.example.com" }]);

function harness(id: string) {
  const resumes: string[] = [];
  let ends = 0;
  const act = { reject() {}, cancelForm() {}, steer() {}, resume(_s: string, t: string) { resumes.push(t); }, allow() {}, briefChild() {} };
  const h = eventHandler(id, ROOT, () => { ends++; }, act);
  const done = () => {
    h({ type: "session.tool.called", data: { sessionID: ROOT, id: "t" + Math.random(), input: {} } });
    h({ type: "session.tool.success", data: { sessionID: ROOT, id: "t", content: [] } });
    h({ type: "session.text.ended", data: { sessionID: ROOT, text: "DONE\nsummary" } });
    h({ type: "session.step.ended", data: { sessionID: ROOT } });
    h({ type: "session.execution.succeeded", data: { sessionID: ROOT } });
  };
  return { resumes, ends: () => ends, done };
}
const coverRecon = (id: string) => { for (const k of RECON_KEYS) store.recordCoverage(id, { targetId: RECON_TARGET, cls: k, outcome: "clean", evidence: "x" }); };
const coverTarget = (id: string, tid: string) => { for (const k of APP_KEYS) store.recordCoverage(id, { targetId: tid, cls: k, outcome: "clean", evidence: "x" }); };
// Clear the per-app depth floor the way a real run does: decide the auth posture and map the app
// (features recorded ⇒ it was actually opened/characterised), so the gate advances past the new
// auth/depth stages to scope/correlation.
const deepen = (id: string, tid: string) => store.setAppMap(id, tid, { features: [{ name: "home", note: "mapped" }], authState: "unauthenticated" });

// --- A: DONE during recon (nothing covered) is held and sent back to recon ---
const a = store.createSession({ title: "a", goalText: "g", scopeJson: SCOPE, configJson: "{}" });
store.setStatus(a, "running");
const HA = harness(a);
HA.done();
ok("A: DONE in recon does NOT finish", HA.ends() === 0 && store.getSession(a)?.status === "running");
ok("A: sent back to recon / register targets", HA.resumes.length === 1 && /recon/i.test(HA.resumes[0]) && /target_add/.test(HA.resumes[0]));

// --- B: recon done + a target with pending classes → held, pointed at that target ---
const b = store.createSession({ title: "b", goalText: "g", scopeJson: SCOPE, configJson: "{}" });
store.setStatus(b, "running");
coverRecon(b);
const tB = store.addTarget(b, { name: "billing portal" });
store.recordCoverage(b, { targetId: tB, cls: "route_discovery", outcome: "clean", evidence: "x" }); // partial
const HB = harness(b);
HB.done();
ok("B: DONE with an uncovered target does NOT finish", HB.ends() === 0);
ok("B: nudge names the target and remaining classes", HB.resumes.length === 1 && HB.resumes[0].includes("billing portal") && HB.resumes[0].includes("injection"));

// --- C: fully covered → pushed once to correlation, then allowed through ---
const c = store.createSession({ title: "c", goalText: "g", scopeJson: SCOPE, configJson: "{}" });
store.setStatus(c, "running");
coverRecon(c);
const tC = store.addTarget(c, { name: "api", hosts: ["api.example.com"] });
coverTarget(c, tC); deepen(c, tC);
const HC = harness(c);
HC.done();
ok("C: first DONE pushes the correlation pass (not finished)", HC.ends() === 0 && HC.resumes.length === 1 && /correlat/i.test(HC.resumes[0]));
HC.done();
ok("C: second DONE finishes (no open hypotheses)", HC.ends() === 1 && store.getSession(c)?.status === "done");

// --- D: anti-trap — a run that keeps saying DONE with no new coverage is let through ---
const d = store.createSession({ title: "d", goalText: "g", scopeJson: SCOPE, configJson: "{}" });
store.setStatus(d, "running");
const HD = harness(d);
for (let i = 0; i < COVERAGE_STALL_MAX; i++) HD.done();
ok(`D: held for ${COVERAGE_STALL_MAX} no-progress DONEs`, HD.ends() === 0 && HD.resumes.length === COVERAGE_STALL_MAX);
HD.done();
ok("D: let through after the stall cap", HD.ends() === 1 && store.getSession(d)?.status === "done");

// --- E: empty scope → coverage gate is skipped entirely (finishes at once) ---
const e = store.createSession({ title: "e", goalText: "g", scopeJson: "[]", configJson: "{}" });
store.setStatus(e, "running");
const HE = harness(e);
HE.done();
ok("E: empty scope skips the coverage gate", HE.ends() === 1 && HE.resumes.length === 0 && store.getSession(e)?.status === "done");

// --- F: progress resets the stall counter (a working run is never capped out) ---
const f = store.createSession({ title: "f", goalText: "g", scopeJson: SCOPE, configJson: "{}" });
store.setStatus(f, "running");
coverRecon(f);
const tF = store.addTarget(f, { name: "shop" });
const HF = harness(f);
// cover one class between each DONE, more times than the stall cap — must never finish early
for (let i = 0; i < COVERAGE_STALL_MAX + 2 && i < APP_KEYS.length - 1; i++) {
  store.recordCoverage(f, { targetId: tF, cls: APP_KEYS[i]!, outcome: "clean", evidence: "x" });
  HF.done();
}
ok("F: making progress is never capped out", HF.ends() === 0);

// --- G: scope breadth — a covered target in one domain, but a second in-scope domain is untouched ---
const g = store.createSession({ title: "g", goalText: "g",
  scopeJson: JSON.stringify([{ kind: "wildcard", value: "*.example.com" }, { kind: "wildcard", value: "*.other.com" }]), configJson: "{}" });
store.setStatus(g, "running");
coverRecon(g);
const tG = store.addTarget(g, { name: "api", hosts: ["api.example.com"] });
coverTarget(g, tG); deepen(g, tG);
const HG = harness(g);
HG.done();
ok("G: DONE with an untouched in-scope domain does NOT finish", HG.ends() === 0 && HG.resumes.length === 1);
ok("G: nudge names the untouched domain", /other\.com/.test(HG.resumes[0]) && /no target/.test(HG.resumes[0]));
// registering a target for the second domain clears the gap → next DONE moves on to correlation
const tG2 = store.addTarget(g, { name: "other site", hosts: ["www.other.com"] });
coverTarget(g, tG2); deepen(g, tG2);
HG.done();
ok("G: covering the second domain advances to the correlation pass", /correlat/i.test(HG.resumes[HG.resumes.length - 1]));

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
