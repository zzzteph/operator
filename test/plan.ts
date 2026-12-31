// The planner/coverage ledger. Pure logic (checklist keys, phase derivation, the gate decision)
// plus a store round-trip (targets + coverage cells → planView). No engine, no network.
//   OPERATOR_DB=<scratch>/x.db bun run test/plan.ts
import {
  RECON_KEYS, APP_KEYS, RECON_TARGET, pendingOf, derivePhase, coverageGate,
  discoveryEvidenceOk, isDiscoveryClass, correlationHints,
  baseDomain, scopeDomainsOf, scopeGapOf,
  isAuthSensitiveClass, looksLikeAuthWall, blockedAttackEvidenceOk, credsGapOf, DEPTH_MIN_EXCHANGES,
  hostDepthGaps, BATTERY_CLASSES, HOST_DEPTH_MIN, RECON_COMPLETE_MIN, type PlanState, type TargetCoverage,
} from "../src/plan";
import { cidrSize, ipInCidr } from "../src/scope";
import * as store from "../src/store";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) { pass++; } else { fail++; console.log("FAIL:", name); } };

// ---- checklist shape ----
ok("recon checklist has 7 classes incl takeover", RECON_KEYS.length === 7 && RECON_KEYS.includes("subdomains") && RECON_KEYS.includes("cluster") && RECON_KEYS.includes("takeover"));
ok("app checklist has 8 classes", APP_KEYS.length === 8 && APP_KEYS.includes("route_discovery") && APP_KEYS.includes("known_cve"));
ok("recon and app classes don't overlap", !RECON_KEYS.some((k) => APP_KEYS.includes(k)));

// ---- pendingOf ----
ok("pendingOf drops covered keys", JSON.stringify(pendingOf(APP_KEYS, ["route_discovery", "ssrf"])) === JSON.stringify(APP_KEYS.filter((k) => k !== "route_discovery" && k !== "ssrf")));
ok("pendingOf with all covered is empty", pendingOf(APP_KEYS, APP_KEYS).length === 0);

// ---- derivePhase ----
const reconState: PlanState = { reconPending: RECON_KEYS.slice(), targets: [] };
ok("phase: nothing done → recon", derivePhase(reconState) === "recon");
ok("phase: recon done but no targets → recon", derivePhase({ reconPending: [], targets: [] }) === "recon");
ok("phase: recon done + a pending target → testing", derivePhase({ reconPending: [], targets: [{ id: "t1", name: "x", covered: [], pending: ["injection"] }] }) === "testing");
ok("phase: recon done + all targets covered → correlation", derivePhase({ reconPending: [], targets: [{ id: "t1", name: "x", covered: APP_KEYS, pending: [], authState: "unauthenticated" }] }) === "correlation");
ok("phase: a target still pending holds it in testing", derivePhase({ reconPending: [], targets: [{ id: "t1", name: "x", covered: APP_KEYS, pending: [], authState: "unauthenticated" }, { id: "t2", name: "y", covered: [], pending: ["ssrf"] }] }) === "testing");

// ---- coverageGate ----
const gRecon = coverageGate(reconState);
ok("gate(recon): blocked", gRecon.blocked && gRecon.phase === "recon");
ok("gate(recon): message points at recon + target_add", /recon/i.test(gRecon.message!) && /target_add/.test(gRecon.message!));

const gTest = coverageGate({ reconPending: [], targets: [{ id: "tA", name: "portal", covered: ["route_discovery"], pending: ["injection", "ssrf"] }] });
ok("gate(testing): blocked and focuses the pending target", gTest.blocked && gTest.phase === "testing" && gTest.focus === "tA");
ok("gate(testing): names the target and its pending classes", gTest.message!.includes("portal") && gTest.message!.includes("injection") && gTest.message!.includes("ssrf"));

const gTestDone = coverageGate({ reconPending: [], targets: [{ id: "tA", name: "portal", covered: APP_KEYS, pending: [], authState: "unauthenticated" }] });
ok("gate(correlation, first): blocked, pushes the correlation pass", gTestDone.blocked && gTestDone.phase === "correlation" && /correlat/i.test(gTestDone.message!));
const gCorrDone = coverageGate({ reconPending: [], targets: [{ id: "tA", name: "portal", covered: APP_KEYS, pending: [], authState: "unauthenticated" }] }, { correlationNudged: true });
ok("gate(correlation, after nudge): no longer blocked", !gCorrDone.blocked && gCorrDone.phase === "correlation");

// ---- discovery-artifact rule ----
ok("discovery classes include route_discovery + subdomains", isDiscoveryClass("route_discovery") && isDiscoveryClass("subdomains") && !isDiscoveryClass("injection"));
ok("discovery: bare 'nothing found' is rejected", !discoveryEvidenceOk("nothing found"));
ok("discovery: empty is rejected", !discoveryEvidenceOk("") && !discoveryEvidenceOk(undefined));
ok("discovery: tool + count passes", discoveryEvidenceOk("ffuf: 5000 paths from a wordlist, 3 found"));
ok("discovery: subfinder count passes", discoveryEvidenceOk("subfinder found 300 subdomains, 40 live"));
ok("discovery: scale noun + number passes", discoveryEvidenceOk("tested 320 parameters, none reflected"));
ok("discovery: words with no number are rejected", !discoveryEvidenceOk("ran ffuf against the wordlist, clean"));

// ---- correlation hints ----
const hShared = correlationHints([
  { name: "intranet", tech: "TYPO3 11", hosts: ["a.example.com"] },
  { name: "careers", tech: "typo3 cms", hosts: ["b.example.com"] },
]);
ok("hints: shared stack across targets", hShared.some((h) => /TYPO3/.test(h) && /replays/.test(h)));
const hIdp = correlationHints([
  { name: "portal", note: "login via SAML SSO" },
  { name: "admin", tech: "uses saml" },
]);
ok("hints: shared IdP across targets", hIdp.some((h) => /SAML/.test(h)));
const hDev = correlationHints([{ name: "api", hosts: ["dev.example.com", "api.example.com"] }]);
ok("hints: dev/staging host flagged", hDev.some((h) => /Non-production/.test(h)));
const hFound = correlationHints([
  { name: "shopA", tech: "Magento", cells: [{ class: "injection", outcome: "found" }] },
  { name: "shopB", tech: "magento 2" },
]);
ok("hints: finding on a clustered target → replay", hFound.some((h) => /confirmed/.test(h) && /shopB/.test(h)));
ok("hints: nothing shared → no stack/idp hints", correlationHints([{ name: "lone", tech: "Rails" }]).every((h) => !/replays|SAML/.test(h)));
const gHints = coverageGate({ reconPending: [], targets: [{ id: "tA", name: "x", covered: APP_KEYS, pending: [], authState: "unauthenticated" }] }, { hints: ["LEAD-ONE marker"] });
ok("gate(correlation): includes provided hints", gHints.message!.includes("LEAD-ONE marker"));

// ---- scope breadth (blind-spot veto) ----
ok("baseDomain: wildcard → eTLD+1", baseDomain("*.acme.test") === "acme.test");
ok("baseDomain: deep host → eTLD+1", baseDomain("my.app.beta.test") === "beta.test");
ok("baseDomain: url + port stripped", baseDomain("https://api.gamma.test:443/x") === "gamma.test");
ok("baseDomain: ip kept literal", baseDomain("10.0.0.1") === "10.0.0.1");
ok("scopeDomainsOf: dedupes to registrable domains", JSON.stringify(scopeDomainsOf([
  { kind: "wildcard", value: "*.acme.test" }, { kind: "host", value: "www.acme.test" }, { kind: "wildcard", value: "*.delta.test" },
]).sort()) === JSON.stringify(["acme.test", "delta.test"]));
ok("scopeGapOf: domains with no target are the gap", JSON.stringify(scopeGapOf(["acme.test", "delta.test", "epsilon.test"], [
  { hosts: ["app.acme.test"] }, { hosts: ["x.epsilon.test", "y.epsilon.test"] },
]).sort()) === JSON.stringify(["delta.test"]));
ok("scopeGapOf: all touched → empty", scopeGapOf(["acme.test"], [{ hosts: ["a.acme.test"] }]).length === 0);
// CIDR scope entries: baseDomain can't round-trip a range, so cover them by range or in-range IP
ok("scopeGapOf: a CIDR with no target is a gap", JSON.stringify(scopeGapOf(["10.10.50.0/28"], [{ hosts: ["wp.acme.test"] }])) === JSON.stringify(["10.10.50.0/28"]));
ok("scopeGapOf: a target naming the literal CIDR covers it", scopeGapOf(["10.10.50.0/28"], [{ hosts: ["10.10.50.0/28"] }]).length === 0);
ok("scopeGapOf: a target with an IP inside the range covers it", scopeGapOf(["10.10.50.0/28"], [{ hosts: ["10.10.50.5"] }]).length === 0);
ok("scopeGapOf: an IP outside the range does NOT cover it", JSON.stringify(scopeGapOf(["10.10.50.0/28"], [{ hosts: ["10.20.0.9"] }])) === JSON.stringify(["10.10.50.0/28"]));
ok("scopeGapOf: domains and CIDRs judged independently", JSON.stringify(scopeGapOf(["acme.test", "10.10.50.0/28"], [{ hosts: ["a.acme.test"] }])) === JSON.stringify(["10.10.50.0/28"]));
// gate: all registered targets covered, but a scope domain is untouched → scope veto (not correlation)
const gGap = coverageGate({ reconPending: [], scopeGap: ["delta.test", "epsilon.test"],
  targets: [{ id: "t1", name: "portal", covered: APP_KEYS, pending: [], authState: "unauthenticated" }] });
ok("gate(scope): blocked with kind scope", gGap.blocked && gGap.kind === "scope");
ok("gate(scope): names untouched domains", gGap.message!.includes("delta.test") && gGap.message!.includes("epsilon.test"));
ok("gate(scope): fires before correlation", gGap.message!.includes("no target") && !/correlation pass/i.test(gGap.message!));
// no gap → falls through to correlation
const gNoGap = coverageGate({ reconPending: [], scopeGap: [],
  targets: [{ id: "t1", name: "portal", covered: APP_KEYS, pending: [], authState: "unauthenticated" }] });
ok("gate(no gap): proceeds to correlation", gNoGap.kind === "correlation");

// ---- store round-trip ----
store.open();
const sid = store.createSession({ title: "plan", goalText: "g", scopeJson: JSON.stringify([{ kind: "wildcard", value: "*.example.com" }]), configJson: "{}" });

// recon coverage accumulates and shrinks the pending set
store.recordCoverage(sid, { targetId: RECON_TARGET, cls: "subdomains", outcome: "clean", evidence: "subfinder run" });
let v = store.planView(sid);
ok("store: recon class recorded shows covered", v.recon.covered.includes("subdomains") && !v.recon.pending.includes("subdomains"));
ok("store: phase still recon (checklist incomplete, no targets)", v.phase === "recon");

for (const k of RECON_KEYS) store.recordCoverage(sid, { targetId: RECON_TARGET, cls: k, outcome: "clean", evidence: "x" });
v = store.planView(sid);
ok("store: full recon checklist → no recon pending", v.recon.pending.length === 0);
ok("store: recon done but no targets keeps phase recon", v.phase === "recon");

const tid = store.addTarget(sid, { name: "customer portal", kind: "app", hosts: ["app.example.com"], tech: "Django" });
ok("store: target listed", store.listTargets(sid).some((t) => t.id === tid && t.name === "customer portal"));
v = store.planView(sid);
ok("store: a pending target moves phase to testing", v.phase === "testing" && v.targets[0].pending.length === APP_KEYS.length);

// a 'found' cell counts as covered (examined), not pending
store.recordCoverage(sid, { targetId: tid, cls: "injection", outcome: "found", evidence: "finding_xyz" });
v = store.planView(sid);
ok("store: a 'found' cell counts as covered", v.targets[0].covered.includes("injection") && !v.targets[0].pending.includes("injection"));

// 'na' with a note also covers, and the note is kept on the target
store.recordCoverage(sid, { targetId: tid, cls: "ssrf", outcome: "na", note: "no outbound features" });
store.appendTargetNote(sid, tid, "[ssrf] no outbound features");
v = store.planView(sid);
ok("store: 'na' cell counts as covered", v.targets[0].covered.includes("ssrf"));
ok("store: target note is retained", v.targets[0].note.includes("no outbound features"));

// cover the rest → phase correlation
for (const k of APP_KEYS) store.recordCoverage(sid, { targetId: tid, cls: k, outcome: "clean", evidence: "e" });
v = store.planView(sid);
ok("store: all app classes covered → correlation", v.phase === "correlation" && v.targets[0].pending.length === 0);

// upsert: re-recording a class overwrites, doesn't duplicate
const before = store.coverageCells(sid).length;
store.recordCoverage(sid, { targetId: tid, cls: "injection", outcome: "clean", evidence: "re-tested" });
ok("store: re-recording a class upserts (no duplicate)", store.coverageCells(sid).length === before);

// ---- application model: auth state, functionality map, blocked outcome, creds gate ----
ok("auth-sensitive classes are the login-gated ones", isAuthSensitiveClass("access_control") && isAuthSensitiveClass("authn_authz") && isAuthSensitiveClass("business_logic") && !isAuthSensitiveClass("misconfig"));
ok("auth-wall evidence: 401 is a wall", looksLikeAuthWall("all endpoints return 401 before resolver"));
ok("auth-wall evidence: 403 forbidden is a wall", looksLikeAuthWall("403 Forbidden without a session"));
ok("auth-wall evidence: 'requires login' is a wall", looksLikeAuthWall("the deals API requires login"));
ok("auth-wall evidence: a real test is not a wall", !looksLikeAuthWall("fuzzed 40 ids as user A, none leaked user B's data"));
ok("auth-wall evidence: a 200 result is not a wall", !looksLikeAuthWall("got HTTP 200, reflected param, no XSS"));

// blockedAttackEvidenceOk: 'blocked' on an auth-sensitive class is earned only after attacking the wall.
// A login merely existing is not an attack → stays untested (false); naming a concrete attempt → true.
ok("blocked-attack: a bare login wall is NOT enough", !blockedAttackEvidenceOk("TYPO3 backend login form, requires credentials"));
ok("blocked-attack: a 401 alone is NOT enough", !blockedAttackEvidenceOk("wp-admin returns 401, no credentials"));
ok("blocked-attack: empty/short is rejected", !blockedAttackEvidenceOk("") && !blockedAttackEvidenceOk(undefined) && !blockedAttackEvidenceOk("403"));
ok("blocked-attack: default-cred spray attempt passes", blockedAttackEvidenceOk("tried admin:admin and 20 default creds, all 401"));
ok("blocked-attack: user enumeration + spray passes", blockedAttackEvidenceOk("username enumeration via /?author=1, then password spray failed"));
ok("blocked-attack: unauthenticated API/IDOR probe passes", blockedAttackEvidenceOk("checked /api/v3 for IDOR without a session, still 401"));
ok("blocked-attack: SSO/JWT confusion attempt passes", blockedAttackEvidenceOk("OAuth redirect_uri swap and JWT alg:none both rejected"));
ok("blocked-attack: leaked-secret pivot attempt passes", blockedAttackEvidenceOk("leaked client_secret from .env did not unlock the token endpoint"));
ok("blocked-attack: an auth-bypass CVE attempt passes", blockedAttackEvidenceOk("tested CVE-2024-1234 auth bypass on /admin, patched"));

// credsGapOf: an app is a creds gap when auth-walled, or an auth-sensitive class is blocked
ok("credsGap: auth_wall app is a gap", JSON.stringify(credsGapOf([{ name: "portal", authState: "auth_wall" }])) === JSON.stringify(["portal"]));
ok("credsGap: blocked auth-sensitive cell is a gap", JSON.stringify(credsGapOf([{ name: "api", cells: [{ class: "access_control", outcome: "blocked" }] }])) === JSON.stringify(["api"]));
ok("credsGap: blocked on a non-sensitive class is NOT a gap", credsGapOf([{ name: "x", cells: [{ class: "misconfig", outcome: "blocked" }] }]).length === 0);
ok("credsGap: credentialed/clean app is not a gap", credsGapOf([{ name: "ok", authState: "credentialed", cells: [{ class: "access_control", outcome: "clean" }] }]).length === 0);

// the credentials gate fires once, before correlation, then yields
const gCreds = coverageGate({ reconPending: [], scopeGap: [], credsGap: ["portal", "api"],
  targets: [{ id: "t1", name: "portal", covered: APP_KEYS, pending: [], authState: "unauthenticated" }] });
ok("gate(credentials): blocked with kind credentials", gCreds.blocked && gCreds.kind === "credentials");
ok("gate(credentials): names the walled apps + the tool", gCreds.message!.includes("portal") && gCreds.message!.includes("api") && gCreds.message!.includes("operator_need_credentials"));
ok("gate(credentials): fires before correlation", !/correlation pass/i.test(gCreds.message!));
const gCredsDone = coverageGate({ reconPending: [], scopeGap: [], credsGap: ["portal"],
  targets: [{ id: "t1", name: "portal", covered: APP_KEYS, pending: [], authState: "unauthenticated" }] }, { credsNudged: true });
ok("gate(credentials, after nudge): proceeds to correlation", gCredsDone.kind === "correlation");
ok("gate(no creds gap): skips straight to correlation", coverageGate({ reconPending: [], scopeGap: [], credsGap: [], targets: [{ id: "t1", name: "p", covered: APP_KEYS, pending: [], authState: "unauthenticated" }] }).kind === "correlation");

// ---- recon surfacing gate: recon that found many hosts must record them as assets ----
const reconDone = () => RECON_KEYS.reduce((o, k) => { o[k] = true; return o; }, {} as Record<string, boolean>);
const stBase = (claimedHosts: number, hostAssets: number): PlanState => ({
  reconPending: [], scopeGap: [], credsGap: [], claimedHosts, hostAssets,
  targets: [{ id: "t1", name: "p", covered: APP_KEYS, pending: [], authState: "unauthenticated", mapped: true, cells: [{ class: "injection", outcome: "clean" }] }],
});
void reconDone;
const gIngest = coverageGate(stBase(640, 20));
ok("gate(recon_ingest): claimed>>recorded blocks with kind recon_ingest", gIngest.blocked && gIngest.kind === "recon_ingest");
ok("gate(recon_ingest): message names both numbers + the tool", gIngest.message!.includes("640") && gIngest.message!.includes("20") && gIngest.message!.includes("operator_asset_record"));
ok("gate(recon_ingest): recording enough hosts clears it", coverageGate(stBase(640, 360)).kind !== "recon_ingest");
ok("gate(recon_ingest): small scope (few claimed) never fires", coverageGate(stBase(10, 0)).kind !== "recon_ingest");
ok("gate(recon_ingest): fires before testing/scope/correlation", coverageGate({ ...stBase(500, 5), targets: [{ id: "t1", name: "p", covered: ["route_discovery"], pending: ["injection"] }] }).kind === "recon_ingest");

// ---- breadth-sweep gate: claimed LIVE hosts must actually be touched, not clustered-and-asserted ----
const stSweep = (claimedLiveHosts: number, touchedHosts: number): PlanState => ({
  reconPending: [], scopeGap: [], credsGap: [], claimedHosts: 0, hostAssets: 0, claimedLiveHosts, touchedHosts,
  targets: [{ id: "t1", name: "p", covered: APP_KEYS, pending: [], authState: "unauthenticated", mapped: true, cells: [{ class: "injection", outcome: "clean" }] }],
});
const gSweep = coverageGate(stSweep(2964, 80));
ok("gate(sweep): many live hosts, few touched blocks with kind sweep", gSweep.blocked && gSweep.kind === "sweep");
ok("gate(sweep): message names both numbers + operator_sweep", gSweep.message!.includes("2964") && gSweep.message!.includes("80") && gSweep.message!.includes("operator_sweep"));
ok("gate(sweep): touching half the live hosts clears it", coverageGate(stSweep(2964, 1500)).kind !== "sweep");
ok("gate(sweep): small live count never fires", coverageGate(stSweep(10, 0)).kind !== "sweep");
ok("gate(sweep): no claimed-live count (0) stays quiet", coverageGate(stSweep(0, 0)).kind !== "sweep");
ok("gate(sweep): fires even with pending test classes", coverageGate({ ...stSweep(500, 10), targets: [{ id: "t1", name: "p", covered: ["route_discovery"], pending: ["injection"], authState: "unauthenticated" }] }).kind === "sweep");
ok("gate(sweep): recon_ingest takes precedence when both apply", coverageGate({ ...stSweep(400, 0), claimedHosts: 500, hostAssets: 5 }).kind === "recon_ingest");

// ---- auth-posture gate: no target may finish with an undecided ("unknown") posture ----
const gAuthUnknown = coverageGate({ reconPending: [], scopeGap: [], targets: [
  { id: "t1", name: "shop", covered: APP_KEYS, pending: [], authState: "unknown", mapped: true },
  { id: "t2", name: "api", covered: APP_KEYS, pending: [] /* authState missing */, mapped: true },
] });
ok("gate(auth): undecided posture blocks with kind auth", gAuthUnknown.blocked && gAuthUnknown.kind === "auth");
ok("gate(auth): names the undecided apps", gAuthUnknown.message!.includes("shop") && gAuthUnknown.message!.includes("api"));
ok("gate(auth): fires before scope and correlation", !/correlation pass/i.test(gAuthUnknown.message!) && !/no target yet/i.test(gAuthUnknown.message!));
ok("gate(auth): a decided posture clears it",
  coverageGate({ reconPending: [], scopeGap: [], credsGap: [], targets: [{ id: "t1", name: "shop", covered: APP_KEYS, pending: [], authState: "credentialed", mapped: true }] }).kind === "correlation");

// ---- depth floor: a covered app that claims a result but was barely touched is sent back ----
const gThin = coverageGate({ reconPending: [], scopeGap: [], targets: [
  { id: "t1", name: "shop", covered: APP_KEYS, pending: [], authState: "unauthenticated", exchanges: 1, mapped: false, cells: [{ class: "injection", outcome: "clean" }] },
] });
ok("gate(depth): thin app blocks with kind depth", gThin.blocked && gThin.kind === "depth");
ok("gate(depth): names the thin app and the real bar", gThin.message!.includes("shop") && /browser/i.test(gThin.message!));
ok("gate(depth): a mapped app clears the floor",
  coverageGate({ reconPending: [], scopeGap: [], credsGap: [], targets: [{ id: "t1", name: "shop", covered: APP_KEYS, pending: [], authState: "unauthenticated", exchanges: 0, mapped: true, cells: [{ class: "injection", outcome: "clean" }] }] }).kind === "correlation");
ok("gate(depth): enough real exchanges clears the floor",
  coverageGate({ reconPending: [], scopeGap: [], credsGap: [], targets: [{ id: "t1", name: "shop", covered: APP_KEYS, pending: [], authState: "unauthenticated", exchanges: DEPTH_MIN_EXCHANGES, mapped: false, cells: [{ class: "injection", outcome: "clean" }] }] }).kind === "correlation");
ok("gate(depth): an all-na app (claims nothing tested) is exempt, not trapped",
  coverageGate({ reconPending: [], scopeGap: [], credsGap: [], targets: [{ id: "t1", name: "dead", covered: APP_KEYS, pending: [], authState: "unauthenticated", exchanges: 0, mapped: false, cells: APP_KEYS.map((k) => ({ class: k, outcome: "na" })) }] }).kind === "correlation");

// ---- per-host depth gate: every live host in a cluster owes the mechanical battery, not one rep ----
ok("BATTERY_CLASSES are the 4 mechanical classes, all app classes", BATTERY_CLASSES.length === 4 && BATTERY_CLASSES.every((k) => APP_KEYS.includes(k)) && BATTERY_CLASSES.includes("known_cve") && !BATTERY_CLASSES.includes("access_control"));
const full = (n: number): Record<string, number> => Object.fromEntries(BATTERY_CLASSES.map((k) => [k, n]));
const stHostDepth = (liveHosts: number, hostClass: Record<string, number>, extra: Partial<TargetCoverage> = {}): PlanState => ({
  reconPending: [], scopeGap: [], credsGap: [], claimedLiveHosts: 0, touchedHosts: 0,
  targets: [{ id: "c1", name: "WP cluster", covered: APP_KEYS, pending: [], authState: "unauthenticated", mapped: true, cells: [{ class: "injection", outcome: "clean" }], liveHosts, hostClass, anomalies: 0, ...extra }],
});
const gHost = coverageGate(stHostDepth(46, full(1)));   // only the representative checked per class
ok("gate(host_depth): a cluster checked on one rep blocks with kind host_depth", gHost.blocked && gHost.kind === "host_depth");
ok("gate(host_depth): message names the cluster, a ratio and operator_battery", gHost.message!.includes("WP cluster") && /\b1\/46\b/.test(gHost.message!) && gHost.message!.includes("operator_battery"));
ok("gate(host_depth): every host battered on every mechanical class clears it", coverageGate(stHostDepth(46, full(46))).kind !== "host_depth");
ok("gate(host_depth): a small cluster (< HOST_DEPTH_MIN) never fires", coverageGate(stHostDepth(HOST_DEPTH_MIN - 1, full(1))).kind !== "host_depth");
ok("gate(host_depth): one lagging battery class still blocks", coverageGate(stHostDepth(46, { ...full(46), known_cve: 10 })).kind === "host_depth");
ok("gate(host_depth): a battery class na'd cluster-wide is exempt",
  coverageGate(stHostDepth(46, { route_discovery: 46, injection: 46, misconfig: 46 /* known_cve absent */ }, { cells: [{ class: "known_cve", outcome: "na" }] })).kind !== "host_depth");
ok("gate(host_depth): deep classes (access_control) are NOT required per host", coverageGate(stHostDepth(46, full(46))).kind !== "host_depth");
ok("gate(host_depth): fires after depth/auth, before scope", coverageGate({ ...stHostDepth(46, full(1)), scopeGap: ["x.test"] }).kind === "host_depth");
const gHostAnom = coverageGate(stHostDepth(46, full(46), { hostClass: { ...full(46), known_cve: 20 }, anomalies: 3 }));
ok("gate(host_depth): surfaces anomalous hosts in the message", gHostAnom.kind === "host_depth" && /3 host/.test(gHostAnom.message!) && /anomal/i.test(gHostAnom.message!));
// hostDepthGaps unit
ok("hostDepthGaps: empty for a small cluster", hostDepthGaps({ id: "c", name: "c", covered: [], pending: [], liveHosts: 2, hostClass: {} }).length === 0);
ok("hostDepthGaps: one gap per under-run battery class, none for deep classes", (() => {
  const gaps = hostDepthGaps({ id: "c", name: "c", covered: [], pending: [], liveHosts: 10, hostClass: { route_discovery: 10, injection: 4 } });
  return gaps.length === 3 && gaps.some((g) => g.cls === "injection" && g.done === 4 && g.total === 10) && gaps.some((g) => g.cls === "misconfig") && !gaps.some((g) => g.cls === "access_control");
})());
ok("hostDepthGaps: a class executed on more hosts than live is capped, not negative", hostDepthGaps({ id: "c", name: "c", covered: [], pending: [], liveHosts: 5, hostClass: full(99) }).length === 0);

// ---- deterministic recon-complete gate: declared ranges scanned + every live host assigned ----
ok("cidrSize: /24 is 256, /32 is 1, /0 is 2^32", cidrSize("10.0.0.0/24") === 256 && cidrSize("1.2.3.4/32") === 1 && cidrSize("0.0.0.0/0") === 2 ** 32);
ok("cidrSize: rejects bad prefix and non-CIDR", cidrSize("10.0.0.0/33") === 0 && cidrSize("10.0.0.0") === 0 && cidrSize("example.com/24") === 0 && cidrSize("") === 0);
ok("ipInCidr: in-range vs out-of-range", ipInCidr("10.0.0.7", "10.0.0.0/24") && !ipInCidr("10.0.1.7", "10.0.0.0/24"));
const stRC = (over: Partial<PlanState> = {}): PlanState => ({
  reconPending: [], scopeGap: [], credsGap: [], claimedHosts: 0, hostAssets: 0, claimedLiveHosts: 0, touchedHosts: 0,
  unassignedLiveHosts: 0, unscannedRanges: [],
  targets: [{ id: "t1", name: "p", covered: APP_KEYS, pending: [], authState: "unauthenticated", mapped: true, cells: [{ class: "injection", outcome: "clean" }], liveHosts: 1, hostClass: {} }],
  ...over,
});
const gUnscanned = coverageGate(stRC({ unscannedRanges: ["10.0.0.0/24", "192.168.1.0/28"] }));
ok("gate(recon_complete): an unscanned declared range blocks", gUnscanned.blocked && gUnscanned.kind === "recon_complete");
ok("gate(recon_complete): names the range and the scan", gUnscanned.message!.includes("10.0.0.0/24") && /scan/i.test(gUnscanned.message!) && gUnscanned.message!.includes("operator_coverage_record"));
const gUnassigned = coverageGate(stRC({ unassignedLiveHosts: 5 }));
ok("gate(recon_complete): live hosts in no application block", gUnassigned.blocked && gUnassigned.kind === "recon_complete");
ok("gate(recon_complete): names the count and operator_sweep/target_add", /5 live host/.test(gUnassigned.message!) && /operator_sweep|operator_target/.test(gUnassigned.message!));
ok("gate(recon_complete): clears when ranges scanned + every live host assigned", coverageGate(stRC()).kind !== "recon_complete");
ok("gate(recon_complete): below RECON_COMPLETE_MIN unassigned never fires", RECON_COMPLETE_MIN === 1 && coverageGate(stRC({ unassignedLiveHosts: RECON_COMPLETE_MIN - 1 })).kind !== "recon_complete");
ok("gate(recon_complete): unscanned range takes precedence over unassigned", coverageGate(stRC({ unscannedRanges: ["10.0.0.0/24"], unassignedLiveHosts: 9 })).message!.includes("10.0.0.0/24"));
ok("gate(recon_complete): fires BEFORE testing (a pending target doesn't mask it)", coverageGate(stRC({ unassignedLiveHosts: 3, targets: [{ id: "t1", name: "p", covered: ["route_discovery"], pending: ["injection"], authState: "unauthenticated", mapped: true }] })).kind === "recon_complete");
ok("gate(recon_complete): fires AFTER sweep (breadth touch comes first)", coverageGate(stRC({ claimedLiveHosts: 2964, touchedHosts: 80, unassignedLiveHosts: 9 })).kind === "sweep");

// store round-trip for the application model
const aid = store.addTarget(sid, { name: "billing app", kind: "app", hosts: ["billing.example.com"], tech: "Rails", authState: "unauthenticated" });
ok("store: target records its auth state", store.planView(sid).targets.find((t) => t.id === aid)?.authState === "unauthenticated");
store.setAppMap(sid, aid, { features: [{ name: "invoice export", note: "GET /invoices/:id.pdf" }], objects: [{ type: "invoiceId", id: "10432" }], roles: ["admin", "member"], authState: "credentialed" });
store.setAppMap(sid, aid, { features: [{ name: "user invite" }], roles: ["member"] }); // merges, dedupes
let av = store.planView(sid).targets.find((t) => t.id === aid)!;
ok("store: app features merged + deduped", av.features.length === 2 && av.features.some((f: any) => f.name === "invoice export") && av.features.some((f: any) => f.name === "user invite"));
ok("store: app objects recorded for IDOR/BOLA", av.objects.length === 1 && (av.objects[0] as any).type === "invoiceId");
ok("store: roles merged + deduped", av.roles.length === 2 && av.roles.includes("admin") && av.roles.includes("member"));
ok("store: auth state advanced to credentialed", av.authState === "credentialed");
ok("store: setAppMap on an unknown target returns false", store.setAppMap(sid, "tgt_nope", { roles: ["x"] }) === false);

// a blocked cell counts as covered (no trap) but raises a creds gap
const wid = store.addTarget(sid, { name: "partner API", kind: "app", hosts: ["api.example.com"] });
for (const k of APP_KEYS) store.recordCoverage(sid, { targetId: wid, cls: k, outcome: k === "access_control" ? "blocked" : "clean", evidence: "e" });
store.setTargetAuthState(sid, wid, "auth_wall");
v = store.planView(sid);
const wv = v.targets.find((t) => t.id === wid)!;
ok("store: blocked cell still counts as covered (no trap)", wv.pending.length === 0 && wv.blocked.includes("access_control"));
ok("store: planView surfaces the creds gap", v.credsGap.includes("partner API") && v.state.credsGap!.includes("partner API"));

// store round-trip: host membership + the live/touched signals the breadth-sweep gate reads
const cid = store.addTarget(sid, { name: "WordPress sites", kind: "cluster", hosts: ["one.example.com"] });
ok("store: attach hosts extends membership, deduped + normalised", (() => {
  const n = store.setTargetHosts(sid, cid, ["ONE.example.com", "https://two.example.com/x", "two.example.com", "three.example.com:443"], "add");
  const hv = store.planView(sid).targets.find((t) => t.id === cid)!;
  return n === 3 && hv.hosts.length === 3 && hv.hosts.includes("two.example.com") && hv.hosts.includes("three.example.com") && !hv.hosts.some((h: string) => h.includes("/") || h.includes(":"));
})());
ok("store: replace mode overwrites membership", store.setTargetHosts(sid, cid, ["only.example.com"], "replace") === 1 && store.planView(sid).targets.find((t) => t.id === cid)!.hosts.length === 1);
ok("store: attach to unknown target returns -1", store.setTargetHosts(sid, "tgt_nope", ["x.example.com"]) === -1);

ok("store: maxClaimedLiveHosts counts only 'live' numbers", store.maxClaimedLiveHosts([
  { class: "subdomains", evidence: "subfinder: 20,150 unique subdomains" },
  { class: "resolve_probe", evidence: "httpx: 2,964 live hosts across 281 domains" },
  { class: "cluster", evidence: "258 live web hosts in the missed domains" },
]) === 2964);
ok("store: maxClaimedLiveHosts is 0 when no 'live' phrase", store.maxClaimedLiveHosts([{ class: "subdomains", evidence: "17,419 unique subdomains" }]) === 0);

// touchedHosts grows with distinct exchanged hosts
const ex = (u: string) => store.recordExchange({ sessionId: sid, method: "GET", url: u, status: 200, request: "GET / HTTP/1.1", response: "HTTP/1.1 200 OK\r\n\r\nok", bytes: 2, durationMs: 1, notes: [], reproduce: "curl" });
const touchedBefore = store.touchedHosts(sid);
ex("https://sweep-a.example.com/"); ex("https://sweep-b.example.com/"); ex("https://sweep-a.example.com/"); // dupe host
ok("store: touchedHosts counts distinct hosts (dupe host once)", store.touchedHosts(sid) === touchedBefore + 2);
ok("store: planView exposes claimedLiveHosts + touchedHosts in state", (() => {
  const st = store.planView(sid).state as any;
  return typeof st.claimedLiveHosts === "number" && typeof st.touchedHosts === "number" && st.touchedHosts >= 2;
})());

// recordAssetsMerge: a later sweep enriches a host enumeration already recorded, not a dropped dup
store.recordAssets(sid, [{ kind: "host", value: "merge.example.com", meta: { via: "subfinder", resolved: true } }]);
store.recordAssetsMerge(sid, [{ kind: "host", value: "merge.example.com", meta: { via: "sweep", live: true, status: 200, title: "Home" } }]);
const mrows = store.queryAssets(sid, { kind: "host", q: "merge.example.com", limit: 10 }).rows as any[];
const mmeta = JSON.parse((mrows.find((a) => a.value === "merge.example.com")?.meta_json) || "{}");
ok("store: merge lands the sweep triage on the existing host", mmeta.via === "sweep" && mmeta.live === true && mmeta.status === 200 && mmeta.title === "Home");
ok("store: merge keeps prior meta keys it didn't touch", mmeta.resolved === true);
ok("store: merge leaves a single row (no duplicate asset)", mrows.filter((a) => a.value === "merge.example.com").length === 1);

// store round-trip: per-host coverage (host_checks) → planView hostClass/liveHosts/anomalies → gate
const bid = store.addTarget(sid, { name: "Drupal cluster", kind: "cluster", hosts: ["d1.example.com", "d2.example.com", "d3.example.com", "d4.example.com"] });
const recN = store.recordHostChecks(sid, bid, [
  { host: "d1.example.com", cls: "route_discovery", outcome: "clean" },
  { host: "D2.EXAMPLE.COM", cls: "route_discovery", outcome: "clean" },          // normalised to match membership
  { host: "https://d3.example.com/x", cls: "route_discovery", outcome: "found", evidence: "200 hit" }, // url form normalised
  { host: "d1.example.com", cls: "known_cve", outcome: "clean" },
  { host: "d4.example.com", cls: "known_cve", outcome: "found", anomaly: true },  // the odd host out
]);
ok("store: recordHostChecks counts every valid row", recN === 5);
let bv = store.planView(sid).targets.find((t) => t.id === bid)! as any;
ok("store: planView exposes per-class host counts (distinct, normalised)", bv.hostClass.route_discovery === 3 && bv.hostClass.known_cve === 2);
ok("store: planView exposes liveHosts = membership size", bv.liveHosts === 4);
ok("store: planView counts anomalous hosts", bv.anomalies === 1);
ok("store: hostDepthGaps sees the real gaps on the stored cluster", (() => {
  const gaps = hostDepthGaps(bv);
  // 4 live hosts; route_discovery 3/4, known_cve 2/4, injection 0/4, misconfig 0/4 → all 4 battery classes gap
  return gaps.length === 4 && gaps.find((g: any) => g.cls === "route_discovery")!.done === 3 && gaps.find((g: any) => g.cls === "injection")!.done === 0;
})());
// re-recording the same (host,class) upserts in place — no double count, outcome updated
store.recordHostChecks(sid, bid, [{ host: "d1.example.com", cls: "route_discovery", outcome: "found", evidence: "re-run" }]);
bv = store.planView(sid).targets.find((t) => t.id === bid)! as any;
ok("store: recordHostChecks upserts (host,class) — no duplicate count", bv.hostClass.route_discovery === 3);
// battering the rest clears the per-host gate for that class
store.recordHostChecks(sid, bid, [{ host: "d4.example.com", cls: "route_discovery", outcome: "clean" }]);
bv = store.planView(sid).targets.find((t) => t.id === bid)! as any;
ok("store: completing a class across all hosts closes its gap", bv.hostClass.route_discovery === 4 && !hostDepthGaps(bv).some((g: any) => g.cls === "route_discovery"));

// store round-trip: the deterministic recon-complete ledger (unscanned ranges + unassigned live hosts)
const rcSid = store.createSession({ title: "rc", goalText: "g", scopeJson: JSON.stringify([{ kind: "cidr", value: "10.0.0.0/24" }, { kind: "host", value: "app.example.com" }]), configJson: "{}" });
ok("store/recon_complete: a declared CIDR with no recon reads as unscanned", ((store.planView(rcSid).state as any).unscannedRanges || []).includes("10.0.0.0/24"));
store.recordAssets(rcSid, [{ kind: "host", value: "10.0.0.7", meta: { live: true, status: 200 } }]);
let rv = store.planView(rcSid).state as any;
ok("store/recon_complete: an in-range live asset marks the range scanned", !rv.unscannedRanges.includes("10.0.0.0/24"));
ok("store/recon_complete: a live host in no target counts as unassigned", rv.unassignedLiveHosts === 1);
const rtid = store.addTarget(rcSid, { name: "range host", kind: "app", hosts: ["10.0.0.7"] });
rv = store.planView(rcSid).state as any;
ok("store/recon_complete: assigning the live host to a target clears it", rv.unassignedLiveHosts === 0 && rtid.length > 0);
// a recon cell naming the range also counts as scanned, even with no in-range asset
const rcSid2 = store.createSession({ title: "rc2", goalText: "g", scopeJson: JSON.stringify([{ kind: "cidr", value: "172.16.5.0/28" }]), configJson: "{}" });
store.recordCoverage(rcSid2, { targetId: RECON_TARGET, cls: "ports", outcome: "clean", evidence: "nmap 172.16.5.0/28: 16 scanned, 2 up" });
ok("store/recon_complete: a recon cell naming the range marks it scanned", !((store.planView(rcSid2).state as any).unscannedRanges || []).includes("172.16.5.0/28"));
// a host asset with no reachability verdict is NOT counted as a live unassigned host (only probed ones)
const rcSid3 = store.createSession({ title: "rc3", goalText: "g", scopeJson: JSON.stringify([{ kind: "wildcard", value: "*.example.com" }]), configJson: "{}" });
store.recordAssets(rcSid3, [{ kind: "host", value: "name-only.example.com", meta: { via: "subfinder" } }]);
ok("store/recon_complete: a bare enumerated name (no live verdict) isn't an unassigned live host", (store.planView(rcSid3).state as any).unassignedLiveHosts === 0);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
