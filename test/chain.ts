/**
 * test/chain — the per-host chain perceptor (chain.ts) plus its store assembler.
 * Pure logic, then a round-trip through host_checks. Needs its own fresh DB:
 *   OPERATOR_DB=/tmp/x/chain.db bun run test/chain.ts
 */
import { hostChainHints, type ChainCluster } from "../src/chain.ts";
import * as store from "../src/store.ts";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) pass++; else { fail++; console.error(`FAIL: ${name}`); } };

const cl = (over: Partial<ChainCluster>): ChainCluster => ({ name: "cluster", tech: "", hosts: [], found: [], anomalies: [], ...over });
const findOne = (hints: string[], sub: string) => hints.find((h) => h.includes(sub));

// ---- 1. battery-replay: a class 'found' on >= 2 hosts is one bug across them ----
{
  const h = hostChainHints({ clusters: [cl({
    name: "WP sites", hosts: ["a.test", "b.test", "c.test"],
    found: [{ host: "a.test", cls: "misconfig" }, { host: "b.test", cls: "misconfig" }, { host: "c.test", cls: "misconfig" }],
  })] });
  const r = findOne(h, "misconfig check fired on 3 hosts");
  ok("replay: a class on 3 hosts yields one replay hint", !!r);
  ok("replay: names the cluster and the hosts", !!r && r.includes("WP sites") && r.includes("a.test") && r.includes("b.test"));
  ok("replay: pushes ONE finding for all affected hosts", !!r && /ONE finding/.test(r));
}
ok("replay: a class on a single host does NOT chain", hostChainHints({ clusters: [cl({ found: [{ host: "a.test", cls: "injection" }] })] }).length === 0);
ok("replay: suppressed when every affected host is already in a finding",
  hostChainHints({ clusters: [cl({ hosts: ["a.test", "b.test"], found: [{ host: "a.test", cls: "sqli" }, { host: "b.test", cls: "sqli" }] })], findingText: "confirmed on a.test and b.test" }).length === 0);
ok("replay: still fires when only some affected hosts are written up",
  !!findOne(hostChainHints({ clusters: [cl({ found: [{ host: "a.test", cls: "misconfig" }, { host: "b.test", cls: "misconfig" }, { host: "c.test", cls: "misconfig" }] })], findingText: "a.test done" }), "aren't written up yet"));

// ---- 2. dev→prod pivot: a loot-class hit on a non-production host + prod siblings ----
{
  const h = hostChainHints({ clusters: [cl({
    name: "portals", hosts: ["dev.portals.com", "www.portals.com", "api.portals.com"],
    found: [{ host: "dev.portals.com", cls: "misconfig" }],
  })] });
  const p = findOne(h, "Non-production");
  ok("pivot: a dev-host loot hit with prod siblings yields a pivot hint", !!p);
  ok("pivot: names the dev host and the prod siblings", !!p && p.includes("dev.portals.com") && p.includes("www.portals.com"));
}
ok("pivot: no prod siblings → no pivot (all hosts are non-prod)",
  !findOne(hostChainHints({ clusters: [cl({ hosts: ["dev.x.com", "staging.x.com"], found: [{ host: "dev.x.com", cls: "misconfig" }] })] }), "Non-production"));
ok("pivot: a non-loot class on a dev host does NOT pivot (nothing to carry)",
  !findOne(hostChainHints({ clusters: [cl({ hosts: ["dev.x.com", "www.x.com"], found: [{ host: "dev.x.com", cls: "route_discovery" }] })] }), "Non-production"));

// ---- 3. anomaly seed: the host that answered differently is a lead ----
{
  const h = hostChainHints({ clusters: [cl({ name: "grid", anomalies: ["odd.grid.test"] })] });
  const a = findOne(h, "answered differently");
  ok("anomaly: an anomalous host yields a seed hint", !!a);
  ok("anomaly: names the odd host", !!a && a.includes("odd.grid.test"));
}

// ---- shape: empty, cap, ordering ----
ok("empty: no found and no anomalies → no hints", hostChainHints({ clusters: [cl({})] }).length === 0);
ok("cap: never more than 6 hints", hostChainHints({ clusters: Array.from({ length: 10 }, (_, i) =>
  cl({ name: `c${i}`, hosts: [`a${i}.test`, `b${i}.test`], found: [{ host: `a${i}.test`, cls: "misconfig" }, { host: `b${i}.test`, cls: "misconfig" }] })) }).length === 6);
{
  const h = hostChainHints({ clusters: [cl({
    name: "mix", hosts: ["dev.mix.com", "www.mix.com"],
    found: [{ host: "dev.mix.com", cls: "misconfig" }, { host: "www.mix.com", cls: "misconfig" }],
    anomalies: ["www.mix.com"],
  })] });
  ok("ordering: replay comes before pivot comes before anomaly",
    h.findIndex((x) => x.includes("fired on")) < h.findIndex((x) => x.includes("Non-production")) &&
    h.findIndex((x) => x.includes("Non-production")) < h.findIndex((x) => x.includes("answered differently")));
}

// ---- store round-trip: host_checks + targets + findings → store.hostChainHints ----
store.open();
const sid = store.createSession({ title: "chain", goalText: "g", scopeJson: "[]", configJson: "{}" });
ok("store: no hints before any battery", store.hostChainHints(sid).length === 0);
const tid = store.addTarget(sid, { name: "Drupal cluster", kind: "cluster", hosts: ["dev.d.com", "www.d.com", "shop.d.com"] });
store.recordHostChecks(sid, tid, [
  { host: "dev.d.com", cls: "misconfig", outcome: "found", anomaly: true },
  { host: "www.d.com", cls: "misconfig", outcome: "found" },
  { host: "shop.d.com", cls: "misconfig", outcome: "found" },
  { host: "www.d.com", cls: "route_discovery", outcome: "clean" },
]);
const sh = store.hostChainHints(sid);
ok("store: assembles a replay hint from the found ledger", !!findOne(sh, "misconfig check fired on 3 hosts"));
ok("store: assembles a dev→prod pivot from the dev host's hit", !!findOne(sh, "Non-production") && !!findOne(sh, "dev.d.com"));
ok("store: assembles an anomaly seed from the flagged host", !!findOne(sh, "answered differently") && !!findOne(sh, "dev.d.com"));
// a finding naming every affected host suppresses the replay
store.recordFinding({ sessionId: sid, severity: "high", detail: "exposed .env leak on dev.d.com, www.d.com, shop.d.com", hypothesisId: "" });
ok("store: a finding covering all affected hosts drops the replay hint", !findOne(store.hostChainHints(sid), "misconfig check fired"));

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
