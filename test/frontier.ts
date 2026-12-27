// The intent-graph planner: the pure derivation (frontier.ts) and the persisted frontier
// (store.syncIntents/frontier/addIntent/closeIntent). Run with its OWN fresh DB:
//   OPERATOR_DB=<scratch>/frontier.db bun run test/frontier.ts
import { deriveIntents, rank, formatFrontier, type FrontierInput } from "../src/frontier.ts";
import * as store from "../src/store.ts";
import { RECON_TARGET } from "../src/plan.ts";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) pass++; else { fail++; console.log("FAIL:", name); } };

// ---------- pure derivation ----------
const input: FrontierInput = {
  targets: [{
    id: "t1", name: "Shop", authState: "unauthenticated",
    pending: ["access_control", "injection", "authn_authz", "ssrf", "business_logic", "misconfig", "known_cve", "route_discovery"],
    objects: [{ type: "orders", id: "1001" }, { type: "users", id: "42" }],
    features: [{ name: "search" }, { name: "avatar import" }, { name: "checkout" }],
  }],
  reconPending: ["subdomains"],
  scopeGap: ["other.test"],
};
const derived = deriveIntents(input);
const titles = derived.map((i) => i.title);
const has = (re: RegExp) => titles.some((t) => re.test(t));

ok("derives an IDOR intent per mapped object", has(/IDOR\/BOLA on orders#1001/) && has(/IDOR\/BOLA on users#42/));
ok("derives an injection intent for an input feature", has(/injection .* in the "search" feature/));
ok("derives an auth-surface intent", has(/Work the auth surface of Shop/));
ok("derives an SSRF intent for a url-ish feature", has(/SSRF via the "avatar import" feature/));
ok("derives a business-logic intent for a flow feature", has(/Abuse the "checkout" business flow/));
ok("keeps a generic cover-the-class intent for every pending class", has(/Cover .* on Shop/));
ok("derives a recon intent anchored to the recon target", derived.some((i) => i.targetId === RECON_TARGET && /^Recon:/.test(i.title)));
ok("derives a scope-gap intent for an untargeted domain", has(/Enumerate other\.test/));
ok("every intent carries a rationale", derived.every((i) => i.rationale.length > 0));

// ranking: concrete access-control beats a generic misconfig cover
const ranked = rank(derived);
const idorIdx = ranked.findIndex((i) => /IDOR\/BOLA on orders#1001/.test(i.title));
const misconfigIdx = ranked.findIndex((i) => /Cover .*Misconfig/i.test(i.title));
ok("access-control IDOR outranks a generic misconfig cover", idorIdx >= 0 && misconfigIdx >= 0 && idorIdx < misconfigIdx);
ok("rank is stable (sorted by priority desc)", ranked.every((i, k) => k === 0 || ranked[k - 1]!.priority >= i.priority));

// formatFrontier preserves caller order and caps
const fmt = formatFrontier([{ title: "A", rationale: "why-a" }, { title: "B" }, { title: "C" }], 2);
ok("formatFrontier caps to n and keeps order", fmt.includes("• A") && fmt.includes("why-a") && fmt.includes("• B") && !fmt.includes("• C"));

// thin app map: a target with no objects/features still gets a generic intent per class
const thin = deriveIntents({ targets: [{ id: "t2", name: "Bare", pending: ["access_control", "injection"] }] });
ok("thin map still yields a frontier (generic per class)", thin.length === 2 && thin.every((i) => /Cover/.test(i.title)));

// ---------- persisted frontier (DB) ----------
const sid = store.createSession({ title: "Frontier run", goalText: "test", scopeJson: JSON.stringify([{ kind: "domain", value: "shop.test" }]), configJson: "{}" });
const t1 = store.addTarget(sid, { name: "Shop", hosts: ["shop.test"], authState: "unauthenticated" });
store.setAppMap(sid, t1, { objects: [{ type: "orders", id: "1001" }, { type: "users", id: "42" }], features: [{ name: "search" }, { name: "checkout" }] });
store.syncIntents(sid);

let open = store.listIntents(sid).filter((i) => i.status === "open");
ok("sync persists planner intents", open.length > 0);
ok("persisted frontier includes the IDOR intent", open.some((i) => /IDOR\/BOLA on orders#1001/.test(i.title)));
const counts0 = store.intentCounts(sid);
ok("intentCounts reports open > 0, done 0", counts0.open > 0 && counts0.done === 0);

const front = store.frontier(sid, 20);
ok("frontier resolves target names (Shop app intents + recon)", front.some((r) => r.targetName === "Shop") &&
  front.find((r) => /IDOR\/BOLA on orders#1001/.test(r.title))?.targetName === "Shop" &&
  front.filter((r) => r.targetName === "recon").every((r) => /^Recon:/.test(r.title)));
ok("frontier is ranked (IDOR near the top, above a generic misconfig cover)",
  front.findIndex((r) => /IDOR\/BOLA on orders#1001/.test(r.title)) < front.findIndex((r) => /Misconfig/i.test(r.title)));

// recording coverage on a class closes that class's intents (can't trap)
const acOpenBefore = store.listIntents(sid).filter((i) => i.class === "access_control" && i.status === "open").length;
store.recordCoverage(sid, { targetId: t1, cls: "access_control", outcome: "clean", evidence: "tested as user A vs B, 40 ids, none leaked" });
store.syncIntents(sid);
const acOpenAfter = store.listIntents(sid).filter((i) => i.class === "access_control" && i.status === "open").length;
ok("access_control had open intents before coverage", acOpenBefore > 0);
ok("coverage on a class closes that class's intents", acOpenAfter === 0);
ok("closed intents are marked done, not deleted", store.listIntents(sid).some((i) => i.class === "access_control" && i.status === "done"));
ok("other classes' intents stay open", store.listIntents(sid).some((i) => i.class === "injection" && i.status === "open"));

// idempotent sync: re-running doesn't duplicate or reopen
const totalA = store.listIntents(sid).length;
store.syncIntents(sid); store.syncIntents(sid);
ok("sync is idempotent (no duplicate intents)", store.listIntents(sid).length === totalA);
ok("sync doesn't reopen a covered class", store.listIntents(sid).filter((i) => i.class === "access_control" && i.status === "open").length === 0);

// agent write-back: add then close
const newId = store.addIntent(sid, { title: "Test SSTI in the invoice template name", targetId: t1, cls: "injection", rationale: "found a template field" });
ok("addIntent returns an id", !!newId);
ok("a duplicate add is ignored", store.addIntent(sid, { title: "Test SSTI in the invoice template name", targetId: t1, cls: "injection" }) === null);
ok("added intent surfaces in the frontier", store.frontier(sid, 50).some((r) => r.id === newId));
ok("closeIntent closes it", store.closeIntent(sid, newId!, "refuted", "no template engine") === true);
ok("closing an already-closed intent returns false", store.closeIntent(sid, newId!, "done") === false);
ok("a refuted intent is out of the open frontier", !store.frontier(sid, 50).some((r) => r.id === newId));

// covering the whole target empties its frontier
for (const c of ["injection", "authn_authz", "ssrf", "business_logic", "misconfig", "known_cve", "route_discovery"])
  store.recordCoverage(sid, { targetId: t1, cls: c, outcome: "clean", evidence: "x" });
ok("a fully-covered target has no open intents of its own", store.frontier(sid, 50).filter((r) => r.targetName === "Shop").length === 0);

console.log(`${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
