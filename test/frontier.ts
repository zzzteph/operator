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
ok("concrete intents carry a scope, generic/recon ones don't",
  derived.filter((i) => /IDOR\/BOLA on orders#1001/.test(i.title)).every((i) => i.scope.length > 0) &&
  derived.filter((i) => /^Cover /.test(i.title)).every((i) => i.scope === "") &&
  derived.filter((i) => /^Recon:/.test(i.title)).every((i) => i.scope === ""));

// endpoint features (ingested from a spec) → one concrete, scoped intent PER ENDPOINT × class
const epInput: FrontierInput = { targets: [{
  id: "t3", name: "API", authState: "unauthenticated",
  pending: ["access_control", "injection", "authn_authz", "ssrf", "business_logic"],
  features: [
    { name: "GET /api/products", note: "params: q, category" },
    { name: "GET /api/health" },
    { name: "GET /api/orders/{id}", note: "params: id" },
    { name: "GET /api/internal/fetch", note: "params: url" },
    { name: "POST /api/admin/delete-user", note: "params: id" },
    { name: "POST /api/checkout", note: "params: total, coupon" },
    { name: "GRAPHQL query user", note: "params: id" },
  ],
}] };
const ep = deriveIntents(epInput);
const ehas = (re: RegExp) => ep.some((i) => re.test(i.title));
ok("endpoint: injection intent per input-taking endpoint", ehas(/Fuzz every input of GET \/api\/products/) && ehas(/Fuzz every input of POST \/api\/checkout/));
ok("endpoint: a GET with no params gets no injection intent", !ehas(/Fuzz every input of GET \/api\/health/));
ok("endpoint: IDOR intent for an id-bearing path", ehas(/IDOR\/BOLA on GET \/api\/orders\/\{id\}/));
ok("endpoint: SSRF intent for a url-ish endpoint", ehas(/SSRF via GET \/api\/internal\/fetch/));
ok("endpoint: authz intent for a privileged path", ehas(/authorization on POST \/api\/admin\/delete-user/));
ok("endpoint: business-logic intent for a checkout flow", ehas(/business flow at POST \/api\/checkout/));
ok("endpoint: GraphQL field with an id → IDOR + injection", ehas(/IDOR\/BOLA on GRAPHQL query user/) && ehas(/Fuzz every input of GRAPHQL query user/));
ok("endpoint intents are scoped to the endpoint", ep.filter((i) => /GET \/api\/products/.test(i.title)).every((i) => i.scope === "GET /api/products"));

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

// recording coverage closes that class's GENERIC intent but NOT its concrete (scoped) leads —
// breadth: one IDOR found doesn't mark every object done. Can't trap (the generic one clears).
const acGenBefore = store.listIntents(sid).filter((i) => i.class === "access_control" && i.status === "open" && i.scope === "").length;
const acConcBefore = store.listIntents(sid).filter((i) => i.class === "access_control" && i.status === "open" && i.scope !== "").length;
store.recordCoverage(sid, { targetId: t1, cls: "access_control", outcome: "clean", evidence: "tested as user A vs B, 40 ids, none leaked" });
store.syncIntents(sid);
const acGenAfter = store.listIntents(sid).filter((i) => i.class === "access_control" && i.status === "open" && i.scope === "").length;
const acConcAfter = store.listIntents(sid).filter((i) => i.class === "access_control" && i.status === "open" && i.scope !== "").length;
ok("access_control had a generic intent before coverage", acGenBefore > 0);
ok("access_control had concrete (object) leads before coverage", acConcBefore > 0);
ok("coverage closes the GENERIC class intent", acGenAfter === 0);
ok("coverage does NOT close concrete scoped leads", acConcAfter === acConcBefore);
ok("the closed generic intent is marked done, not deleted", store.listIntents(sid).some((i) => i.class === "access_control" && i.status === "done" && i.scope === ""));
ok("other classes' generic intents stay open", store.listIntents(sid).some((i) => i.class === "injection" && i.status === "open" && i.scope === ""));

// idempotent sync: re-running doesn't duplicate or reopen
const totalA = store.listIntents(sid).length;
store.syncIntents(sid); store.syncIntents(sid);
ok("sync is idempotent (no duplicate intents)", store.listIntents(sid).length === totalA);
ok("sync doesn't reopen the covered class's generic intent", store.listIntents(sid).filter((i) => i.class === "access_control" && i.status === "open" && i.scope === "").length === 0);

// agent write-back: add then close
const newId = store.addIntent(sid, { title: "Test SSTI in the invoice template name", targetId: t1, cls: "injection", rationale: "found a template field" });
ok("addIntent returns an id", !!newId);
ok("a duplicate add is ignored", store.addIntent(sid, { title: "Test SSTI in the invoice template name", targetId: t1, cls: "injection" }) === null);
ok("added intent surfaces in the frontier", store.frontier(sid, 50).some((r) => r.id === newId));
ok("closeIntent closes it", store.closeIntent(sid, newId!, "refuted", "no template engine") === true);
ok("closing an already-closed intent returns false", store.closeIntent(sid, newId!, "done") === false);
ok("a refuted intent is out of the open frontier", !store.frontier(sid, 50).some((r) => r.id === newId));

// covering the whole target clears its GENERIC class intents, but concrete leads (breadth) persist
for (const c of ["injection", "authn_authz", "ssrf", "business_logic", "misconfig", "known_cve", "route_discovery"])
  store.recordCoverage(sid, { targetId: t1, cls: c, outcome: "clean", evidence: "x" });
store.syncIntents(sid);
ok("a fully-covered target has no open GENERIC intents left",
  store.listIntents(sid).filter((i) => i.target_id === t1 && i.status === "open" && i.scope === "").length === 0);
ok("concrete leads survive full class coverage (breadth)", store.openScopedIntents(sid) > 0);

// ---------- endpoint ingestion + auto-close from a finding ----------
const t2 = store.addTarget(sid, { name: "API", hosts: ["shop.test"], authState: "unauthenticated" });
store.setAppMap(sid, t2, { features: [{ name: "GET /api/products", note: "params: q" }, { name: "GET /api/orders/{id}", note: "params: id" }] });
store.syncIntents(sid);
const apiOpen = store.listIntents(sid).filter((i) => i.target_id === t2 && i.status === "open");
ok("endpoint features yield scoped per-endpoint intents", apiOpen.some((i) => i.scope === "GET /api/products") && apiOpen.some((i) => /IDOR\/BOLA on GET \/api\/orders\/\{id\}/.test(i.title)));
const scopedBefore = store.openScopedIntents(sid);
// a finding whose evidence references /api/products auto-closes that endpoint's intents on next sync
store.recordFinding({ sessionId: sid, severity: "high", detail: "Reflected XSS in GET /api/products via the q parameter", command: "curl 'http://shop.test/api/products?q=<x>'", output: "reflected" });
store.syncIntents(sid);
const productsOpen = store.listIntents(sid).filter((i) => i.scope === "GET /api/products" && i.status === "open").length;
ok("a finding on an endpoint auto-closes its scoped intents", productsOpen === 0);
ok("auto-close marks the intent found", store.listIntents(sid).some((i) => i.scope === "GET /api/products" && i.status === "done" && i.result === "found"));
ok("an unrelated endpoint's intents stay open", store.listIntents(sid).some((i) => i.scope === "GET /api/orders/{id}" && i.status === "open"));
ok("openScopedIntents dropped after the auto-close", store.openScopedIntents(sid) < scopedBefore);

// ---------- the crawl feeds the graph: url/endpoint ASSETS become per-endpoint intents ----------
// (store.crawlAssetMap folds recorded crawl assets onto the target that owns their host, at sync time)
const cs = store.createSession({ title: "Crawl fold", goalText: "t", scopeJson: JSON.stringify([{ kind: "domain", value: "acme.test" }]), configJson: "{}" });
const ct = store.addTarget(cs, { name: "Shop", hosts: ["shop.acme.test"], authState: "unauthenticated" });
store.syncIntents(cs);
const beforeFold = store.openScopedIntents(cs);
ok("a target with no map and no assets has no scoped leads", beforeFold === 0);
// what a katana/browser crawl would record in the asset graph (endpoints carry a method; urls don't)
store.recordAssets(cs, [
  { kind: "endpoint", value: "POST https://shop.acme.test/api/login" },
  { kind: "url", value: "https://shop.acme.test/api/orders/1001?expand=items" },
  { kind: "url", value: "https://shop.acme.test/api/orders/1002" },
  { kind: "url", value: "https://shop.acme.test/assets/app.9f8e.js" },     // static → dropped
  { kind: "url", value: "https://out-of-scope.example.com/api/secret" },  // host not a target → ignored
]);
store.syncIntents(cs);
const foldOpen = store.listIntents(cs).filter((i) => i.target_id === ct && i.status === "open");
ok("crawled url assets mint scoped per-endpoint intents", store.openScopedIntents(cs) > beforeFold);
ok("the two numeric-id orders collapsed to one /api/orders/{id} lead", foldOpen.filter((i) => /GET \/api\/orders\/\{id\}/.test(i.title)).length > 0);
ok("the collapsed order endpoint yields an IDOR lead", foldOpen.some((i) => /IDOR\/BOLA on GET \/api\/orders\/\{id\}/.test(i.title)));
ok("a static .js asset did not become a lead", !foldOpen.some((i) => /app\.9f8e\.js/.test(i.title)));
ok("an out-of-scope host's url did not become a lead", !foldOpen.some((i) => /\/api\/secret/.test(i.title)) && !store.listIntents(cs).some((i) => /\/api\/secret/.test(i.title)));
// fold is stable: re-sync neither duplicates nor reopens
const foldTotal = store.listIntents(cs).length;
store.syncIntents(cs); store.syncIntents(cs);
ok("crawl fold is idempotent (no duplicate/reopened leads)", store.listIntents(cs).length === foldTotal);

console.log(`${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
