// explore-run + autoAssignLiveHosts — the SHARED browser-breadth executor (operator_explore_hosts and
// the orchestrator's autonomous pass both call it) and the deterministic orphan-host binder. Store
// round-trip with STUBBED probe+visit deps — no chromium, no network.
//   OPERATOR_DB=<scratch>/explore-run.db bun run test/explore-run.ts
import { exploreTargetHosts } from "../src/explore-run";
import * as store from "../src/store";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) { pass++; } else { fail++; console.log("FAIL:", name); } };

const SCOPE = JSON.stringify([{ kind: "wildcard", value: "*.example.com" }]);
const scope = JSON.parse(SCOPE);

// A stub browser visit: `pages` screenshots, one API endpoint + one link, one object. Counts its calls.
let visits = 0;
const visit = (url: string, pages: number) => {
  visits++;
  const h = url.replace(/^https?:\/\//, "").replace(/\/.*$/, "");
  if (h in bodies && bodies[h]!.status == null) return Promise.resolve({ ok: false, err: "unreachable" }); // a browser visit to a dead host fails
  return Promise.resolve({
    ok: true,
    pages: Array.from({ length: pages }, (_, i) => ({ shot: `/s${i}.png`, title: "Shop", url })),
    api: [{ method: "GET", url: `${url}api/items`, status: 200 }],
    links: [`${url}about`],
    objects: [{ type: "order", id: "1" }],
  });
};
// A probe keyed by host: identical title for x1/x2 (one app), a different one for x3, dead for x4.
const bodies: Record<string, { status: number | null; body: string }> = {
  "x1.example.com": { status: 200, body: "<title>Shop</title>" },
  "x2.example.com": { status: 200, body: "<title>Shop</title>" },
  "x3.example.com": { status: 200, body: "<title>Blog</title>" },
  "x4.example.com": { status: null, body: "" },
};
const probe = (url: string) => { const h = url.replace(/^https?:\/\//, "").replace(/\/.*$/, ""); return Promise.resolve(bodies[h] ?? { status: 200, body: "<title>X</title>" }); };
const deps = { probe, visit };

// ---- unknown / empty targets ----
{
  const sid = store.createSession({ title: "er", goalText: "g", scopeJson: SCOPE, configJson: "{}" });
  const empty = store.addTarget(sid, { name: "empty", kind: "cluster", hosts: [] });
  const r1 = await exploreTargetHosts(sid, "nope", scope, deps);
  ok("explore-run: unknown target → error", "error" in r1 && r1.error === "unknown target");
  const r2 = await exploreTargetHosts(sid, empty, scope, deps);
  ok("explore-run: no hosts attached → error", "error" in r2 && r2.error === "no hosts attached");
}

// ---- bounded + resumable breadth with per-app deep dedup ----
{
  visits = 0;
  const sid = store.createSession({ title: "er2", goalText: "g", scopeJson: SCOPE, configJson: "{}" });
  const tid = store.addTarget(sid, { name: "cluster", kind: "cluster", hosts: ["x1.example.com", "x2.example.com", "x3.example.com", "x4.example.com"] });

  // First call: cap 2, concurrency 1 for deterministic deep-dedup ordering (x1 deep, x2 baseline-repeat)
  const a = await exploreTargetHosts(sid, tid, scope, deps, { cap: 2, deepPages: 5, concurrency: 1 });
  if ("error" in a) { ok("explore-run: first call succeeds", false); }
  else {
    ok("explore-run: visits exactly the cap", a.visited === 2 && a.total === 4);
    ok("explore-run: deep crawls once per distinct app (identical pair → 1 deep)", a.deep === 1);
    ok("explore-run: screenshots = deep pages + 1 baseline page", a.shots === 6 && visits === 2);
    ok("explore-run: reports hosts left to resume", a.remaining === 2 && a.reached === 2);
    ok("explore-run: explored set is the resume key after call 1", a.explored === 2);
  }
  ok("explore-run: deep crawl fed the app map (features set)", (() => { const t = store.planView(sid).targets.find((t) => t.id === tid)!; return t.mapped && t.features.length > 0; })());

  // Resume: skips the 2 already-explored, visits x3 (new app → deep) and x4 (dead → baseline, browser n/a)
  const b = await exploreTargetHosts(sid, tid, scope, deps, { cap: 10, deepPages: 5, concurrency: 1 });
  if ("error" in b) { ok("explore-run: resume call succeeds", false); }
  else {
    ok("explore-run: resume visits only the unexplored remainder", b.visited === 2 && b.remaining === 0);
    ok("explore-run: a distinct app on resume is deep-crawled; the dead host is not", b.deep === 1);
    ok("explore-run: dead host counted, still recorded explored", b.dead === 1 && b.explored === 4);
  }
  ok("explore-run: whole cluster now explored (resume skips everything)", (() => { const s = store.exploredHostSet(sid, tid); return s.size === 4 && s.has("x4.example.com"); })());
  const c = await exploreTargetHosts(sid, tid, scope, deps);
  ok("explore-run: re-run on a fully-explored cluster does nothing", !("error" in c) && c.visited === 0 && visits === 4);
}

// ---- out-of-scope hosts are recorded explored (na) without a visit ----
{
  visits = 0;
  const sid = store.createSession({ title: "er3", goalText: "g", scopeJson: SCOPE, configJson: "{}" });
  const tid = store.addTarget(sid, { name: "mixed", kind: "cluster", hosts: ["x1.example.com", "evil.other.test"] });
  const r = await exploreTargetHosts(sid, tid, scope, deps, { concurrency: 1 });
  ok("explore-run: out-of-scope host skipped (no visit) but counted explored", !("error" in r) && (r as any).oos === 1 && visits === 1 && (r as any).explored === 2);
}

// ---- autoAssignLiveHosts: bind orphan live hosts to a single catch-all, idempotently ----
{
  const sid = store.createSession({ title: "aa", goalText: "g", scopeJson: SCOPE, configJson: "{}" });
  store.addTarget(sid, { name: "known app", kind: "app", hosts: ["bound.example.com"] });
  store.recordAssets(sid, [
    { kind: "host", value: "bound.example.com", meta: { live: 1 } },  // already bound — must not move
    { kind: "host", value: "orphan1.example.com", meta: { live: 1 } },
    { kind: "subdomain", value: "orphan2.example.com", meta: { status: 200 } },
    { kind: "host", value: "dead.example.com", meta: {} },            // not live → not assigned
  ]);
  const a = store.autoAssignLiveHosts(sid);
  ok("autoAssign: binds exactly the orphaned live hosts", a.assigned === 2 && a.target !== null);
  const cat = store.planView(sid).targets.find((t) => t.name === store.UNCLUSTERED_TARGET)!;
  ok("autoAssign: orphans land in the catch-all cluster", cat && cat.kind === "cluster" && cat.hosts.length === 2 && cat.hosts.includes("orphan1.example.com") && cat.hosts.includes("orphan2.example.com"));
  ok("autoAssign: a bound host is not moved into the catch-all", !cat.hosts.includes("bound.example.com"));
  ok("autoAssign: a non-live host is not assigned", !cat.hosts.includes("dead.example.com"));
  const again = store.autoAssignLiveHosts(sid);
  ok("autoAssign: idempotent — nothing left to assign on a second run", again.assigned === 0 && again.target === null);
  // a newly-discovered orphan is picked up and folded into the SAME catch-all
  store.recordAssets(sid, [{ kind: "host", value: "orphan3.example.com", meta: { live: 1 } }]);
  const third = store.autoAssignLiveHosts(sid);
  ok("autoAssign: a new orphan is folded into the existing catch-all", third.assigned === 1 && store.planView(sid).targets.filter((t) => t.name === store.UNCLUSTERED_TARGET).length === 1);
}

console.log(`explore-run: ${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
