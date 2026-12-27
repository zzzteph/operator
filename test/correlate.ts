/**
 * test/correlate — the store's finding correlation (dedup) + verification stats.
 * Needs its own fresh DB:
 *   OPERATOR_DB=/tmp/x/correlate.db bun run test/correlate.ts
 */
import * as store from "../src/store.ts";
import { findingSignature } from "../src/store.ts";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean, extra?: string) => { if (cond) pass++; else { fail++; console.error(`FAIL: ${name}${extra ? ` — ${extra}` : ""}`); } };
const eq = (name: string, a: unknown, b: unknown) => ok(name, a === b, `got ${JSON.stringify(a)} want ${JSON.stringify(b)}`);

store.open();
const sid = store.createSession({ title: "t", goalText: "g", scopeJson: "[]", configJson: "{}" });

// --- findingSignature ---
ok("same class+endpoint share a signature (ids normalised)",
  findingSignature({ detail: "IDOR on GET /api/orders/8" }) === findingSignature({ detail: "object-level auth: GET /api/orders/9 leaks another user's order" }));
ok("different class on same endpoint → different signature",
  findingSignature({ detail: "SQL injection in GET /api/search" }) !== findingSignature({ detail: "reflected XSS in GET /api/search" }));
ok("no endpoint in text → empty signature (never merged)", findingSignature({ detail: "weak password policy" }) === "");

// --- correlateFindings merges duplicates, keeps the highest severity as canonical ---
const a = store.recordFinding({ sessionId: sid, severity: "medium", detail: "IDOR on GET /api/orders/8" });
const b = store.recordFinding({ sessionId: sid, severity: "high", detail: "Object-level auth missing: GET /api/orders/9 returns another user's order" });
const c = store.recordFinding({ sessionId: sid, severity: "low", detail: "SQLi in GET /api/search?q=" });
const d = store.recordFinding({ sessionId: sid, severity: "critical", detail: "standalone RCE via POST /api/admin/exec" });

const res = store.correlateFindings(sid);
eq("4 findings, 1 is a dup → 3 unique", res.unique, 3);
eq("1 merged", res.merged, 1);
// the medium IDOR should be the duplicate; the high one is canonical
const rowA = store.getFindingRow(a)!, rowB = store.getFindingRow(b)!;
ok("lower-severity duplicate points at the higher-severity canonical", rowA.dup_of === b, `dup_of=${rowA.dup_of}`);
ok("canonical has no dup_of", rowB.dup_of == null);
ok("unrelated findings are not merged", store.getFindingRow(c)!.dup_of == null && store.getFindingRow(d)!.dup_of == null);

// idempotent
const res2 = store.correlateFindings(sid);
eq("correlate is idempotent (unique)", res2.unique, 3);
eq("correlate is idempotent (merged)", res2.merged, 1);

// --- verification stats + openUnverified (over unique findings only) ---
store.setFindingVerify(b, { status: "verified", oracle: "oracle", detail: "marker present", replayedStatus: 200, at: Date.now() });
store.setFindingVerify(c, { status: "refuted", oracle: "oracle", detail: "marker MISSING", replayedStatus: 200, at: Date.now() });
// d stays unverified; a is a duplicate (excluded from stats)
const vs = store.verifyStats(sid);
eq("verified counts the canonical", vs.verified, 1);
eq("refuted counted", vs.refuted, 1);
eq("unverified counts d only (dup excluded)", vs.unverified, 1);
eq("verify total = unique findings", vs.total, 3);

const unv = store.openUnverified(sid);
eq("openUnverified count = 1 (d)", unv.count, 1);
ok("openUnverified lists d, not the dup or the checked ones", unv.items.length === 1 && unv.items[0]!.id === d);

// counts() surfaces the new fields
const counts = store.counts(sid);
eq("counts.findings is the raw total", counts.findings, 4);
eq("counts.uniqueFindings excludes dups", counts.uniqueFindings, 3);
ok("counts.verify roll-up present", counts.verify && counts.verify.verified === 1);

store.deleteSession(sid);
console.log(`correlate: ${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
