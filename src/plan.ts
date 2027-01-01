/**
 * plan — the coverage ledger's pure logic: the checklist of risk classes a run must
 * cover, and the gate that decides whether the run may finish or must keep going.
 *
 * A coverage ledger / frontier gate (simplified): track every
 * surface against a fixed set of risk classes, record each — INCLUDING negative results,
 * so "no finding" is never confused with "not tested" — and refuse to end the run while
 * cells are still uncovered. There is no separate planner model or agent
 * swarm: operator keeps the ledger as external memory for the one OpenCode agent and a
 * single gate (finishGate's bigger sibling) keeps it moving to the next target.
 *
 * The phase is DERIVED from coverage, never stored: recon until the recon checklist is
 * done and apps are registered as targets, then testing until every target is covered,
 * then correlation. Pure and unit-tested; no I/O here.
 */
import { ipInCidr } from "./scope.ts";
export type Phase = "recon" | "testing" | "correlation";
// A recorded cell; absence of a cell = pending. Outcomes: "clean" (tested, nothing found — with
// evidence of what you exercised), "found" (a lead/finding), "na" (does not apply, with a reason),
// "blocked" (you attacked it and genuinely could not get through from here — a WAF, a role you lack,
// a login with no way past). A login is just one feature among many: if there is no way in, THAT class
// is blocked, and you keep exploring every other thing the app exposes. A login never stops a run.
export type Outcome = "clean" | "found" | "na" | "blocked";

// An optional label for an app's login posture — whether a login exists and whether we got in. Purely
// informational: it is shown on the board and may inform testing, but it never gates or ends the run.
export type AuthState = "unknown" | "unauthenticated" | "credentialed" | "auth_wall";
export const AUTH_STATES: AuthState[] = ["unknown", "unauthenticated", "credentialed", "auth_wall"];

export interface RiskClass { key: string; label: string; }

// Recon checklist — the must-do discovery floor (the "recon_surface" phase). Global, recorded
// once against the virtual target "recon".
export const RECON_CLASSES: RiskClass[] = [
  { key: "subdomains", label: "Subdomain enumeration (passive + brute)" },
  { key: "resolve_probe", label: "Resolve & probe for live hosts/apps" },
  { key: "ports", label: "Port & service scan" },
  { key: "wayback", label: "Historical URLs (Wayback / CDX)" },
  { key: "js_secrets", label: "JS / static assets / leaked secrets" },
  { key: "takeover", label: "Subdomain takeover / dangling DNS" },
  { key: "cluster", label: "Fingerprint & group hosts into apps" },
];

// Per-app checklist — the must-attempt classes for each registered target (the "web_api"
// + "auth_access", merged). The agent still tests beyond these; this is the floor.
export const APP_CLASSES: RiskClass[] = [
  { key: "route_discovery", label: "Route & content discovery" },
  { key: "authn_authz", label: "Authentication, SSO & session" },
  { key: "access_control", label: "Access control: IDOR/BOLA, privilege escalation" },
  { key: "injection", label: "Injection: SQLi, XSS, SSTI, command" },
  { key: "ssrf", label: "SSRF & outbound/request forgery" },
  { key: "business_logic", label: "Business-logic abuse" },
  { key: "misconfig", label: "Misconfiguration / exposure / secrets" },
  { key: "known_cve", label: "Known CVEs for the stack" },
];

export const RECON_KEYS = RECON_CLASSES.map((c) => c.key);
export const APP_KEYS = APP_CLASSES.map((c) => c.key);
export const RECON_TARGET = "recon"; // reserved target id for the global recon checklist

export function isReconClass(k: string): boolean { return RECON_KEYS.includes(k); }
export function isAppClass(k: string): boolean { return APP_KEYS.includes(k); }

export interface TargetCoverage {
  id: string;
  name: string;
  covered: string[]; // class keys with a recorded cell
  pending: string[]; // app class keys with no cell yet
  authState?: string; // decided auth posture (unknown until the agent sets it)
  exchanges?: number; // real HTTP requests actually sent at this target's hosts
  mapped?: boolean;   // app_map / browser_map characterised it (features recorded)
  cells?: { class: string; outcome: string }[]; // recorded outcomes, for credible-coverage checks
  liveHosts?: number; // in-scope live hosts attached to this cluster (hosts_json membership)
  hostClass?: Record<string, number>; // per risk class, distinct hosts the class was executed against
  anomalies?: number; // hosts that answered differently from the cluster and still need a look
  explored?: number;  // distinct hosts opened in a browser (screenshot + render) via operator_explore_hosts
}

// A battery class still un-executed against some of a cluster's live hosts. The host_depth gate
// turns these into the one concrete next step: run operator_battery for `cls` across the remaining.
export interface HostDepthGap { id: string; name: string; cls: string; done: number; total: number; remaining: number; }
/** The battery classes still owed on a cluster: for each mechanical class not N/A cluster-wide,
 *  whether every live host has had it executed. Empty when the cluster is small (< HOST_DEPTH_MIN)
 *  or every host is covered. Pure — reads only the per-host counts planView attached. */
export function hostDepthGaps(t: TargetCoverage): HostDepthGap[] {
  const live = t.liveHosts ?? 0;
  if (live < HOST_DEPTH_MIN) return [];
  const na = new Set((t.cells ?? []).filter((c) => c.outcome === "na").map((c) => c.class));
  const hc = t.hostClass ?? {};
  const out: HostDepthGap[] = [];
  for (const k of BATTERY_CLASSES) {
    if (na.has(k)) continue;
    const done = Math.min(hc[k] ?? 0, live);
    if (done < live) out.push({ id: t.id, name: t.name, cls: k, done, total: live, remaining: live - done });
  }
  return out;
}

// A target clears the depth floor by either being mapped in a browser (which itself drives real
// requests) or having been hit with at least this many real HTTP exchanges. Below that, with no
// map, a "covered" checklist is a claim the agent never backed with interaction.
export const DEPTH_MIN_EXCHANGES = 4;
function depthReached(t: TargetCoverage): boolean {
  return !!t.mapped || (t.exchanges ?? 0) >= DEPTH_MIN_EXCHANGES;
}
// Did the agent claim it actually tested something here (vs. marking every class na = "nothing to
// test")? Only apps that claim a result are held to the depth floor, so a dead-domain placeholder
// (all na) can't deadlock the run.
function claimsTested(t: TargetCoverage): boolean {
  return (t.cells ?? []).some((c) => c.outcome === "clean" || c.outcome === "found");
}
export interface PlanState {
  reconPending: string[];     // recon class keys still uncovered
  targets: TargetCoverage[];  // real targets (recon excluded)
  scopeGap?: string[];        // in-scope domains with no registered target (breadth blind spots)
  claimedHosts?: number;      // most live/resolved hosts the agent's own recon evidence claims to have found
  hostAssets?: number;        // in-scope hosts actually recorded in the asset graph (operator_asset_record)
  claimedLiveHosts?: number;  // live (httpx-reachable) hosts the agent's recon evidence claims — the explorable surface
  touchedHosts?: number;      // distinct in-scope hosts operator actually sent an HTTP request to
  unassignedLiveHosts?: number; // live host assets (recon proved reachable) that belong to no target — apps not identified
  unscannedRanges?: string[];   // declared CIDR ranges with no recon landing — finite, so demonstrably not scanned
}

// Below this many claimed hosts the surfacing gate stays quiet — a small scope doesn't need the
// push. Above it, the recorded host assets must be at least this fraction of what recon claims, or
// the discovery is trapped in a scratch file instead of being tracked, browsable and testable.
export const RECON_INGEST_MIN = 25;
export const RECON_INGEST_FRACTION = 0.5;

// Breadth-sweep floor. Below this many claimed LIVE hosts the sweep gate stays quiet. Above it, the
// agent must have actually touched (sent an HTTP request to) at least this fraction of the live
// hosts recon found — otherwise it clustered a few hundred hosts into a handful of targets, tested
// one host per cluster, and left the rest live-but-unprobed. Recording a host is not exploring it.
export const SWEEP_MIN = 25;
export const SWEEP_FRACTION = 0.5;

// Deterministic recon-complete floor. Once the agent believes recon is done, operator checks it against
// the ledger, not the agent's word. At least this many live hosts must be left unassigned to an
// application before the gate pushes back — one stray asset mid-clustering shouldn't nag, but a batch of
// reachable hosts that belong to no target is recon that stopped short. (Unscanned ranges always push,
// floor or not: a declared finite range left unscanned is unambiguous.)
export const RECON_COMPLETE_MIN = 1;

// PER-HOST DEPTH. The host, not the cluster, is the unit of depth: a host discovered inside a range
// is owed the same per-class examination as one submitted on its own — no testing a representative
// and asserting its neighbours. The mechanical classes below are where a different host hides a
// different bug (an unpatched version, a dev host with debug on, one extra exposed file), so they
// are EXECUTED against every host in the cluster via operator_battery. The deep classes are the same
// across identical deployments, so they are worked on a representative and on any host the battery
// flags anomalous; identical hosts inherit that result. A cluster with at least HOST_DEPTH_MIN live
// hosts owes this; below it the normal per-target checklist already reaches each host.
export const BATTERY_CLASSES = ["route_discovery", "injection", "misconfig", "known_cve"];
export const DEEP_CLASSES = ["authn_authz", "access_control", "ssrf", "business_logic"];
export const HOST_DEPTH_MIN = 3;
// BROWSER BREADTH: every bound live host must be opened in a browser at least once (a screenshot +
// what it renders), not merely HTTP-probed — that is the only way a text model "sees" each app.
// operator_explore_hosts drives this deterministically (baseline every host + a deep crawl once per
// distinct app). Gate a cluster once it carries EXPLORE_MIN live hosts; clear at EXPLORE_FRACTION of
// them explored (a margin for genuinely dead hosts, which still record as explored/na).
export const EXPLORE_MIN = 3;
export const EXPLORE_FRACTION = 0.9;

/** Classes in `keys` that have no recorded cell in `covered`. */
export function pendingOf(keys: string[], covered: Iterable<string>): string[] {
  const have = new Set(covered);
  return keys.filter((k) => !have.has(k));
}

/** The phase is a pure function of coverage — never stored, so it can't drift. */
export function derivePhase(st: PlanState): Phase {
  if (st.reconPending.length > 0 || st.targets.length === 0) return "recon";
  if (st.targets.some((t) => t.pending.length > 0)) return "testing";
  return "correlation";
}

// ---- scope breadth (a frontier blind-spot veto, keyed on the scope's own domains) ----
// The per-target checklist proves the registered targets are tested — but not that the targets
// cover the whole scope. A big multi-domain scope where the agent registers targets for only a
// few domains would otherwise finish "complete". So we also veto the finish while an in-scope
// registrable domain has no target. Cheap: derived from the scope + the targets' hosts, no asset
// graph, no re-parsing. eTLD+1 by last two labels — right for flat ccTLDs (e.g. *.example.nl).
export function baseDomain(host: string): string {
  let h = (host || "").toLowerCase().trim().replace(/^\*\./, "").replace(/^[a-z]+:\/\//, "");
  h = h.split("/")[0]!.split("?")[0]!.split("#")[0]!.replace(/\.$/, "");
  h = h.replace(/:\d+$/, "");
  if (/^[0-9.]+$/.test(h) || h.includes(":")) return h; // ipv4 / ipv6 — keep literal
  const labels = h.split(".").filter(Boolean);
  return labels.length <= 2 ? h : labels.slice(-2).join(".");
}
/** The distinct in-scope registrable domains (wildcards and hosts reduced to eTLD+1; IPs/CIDRs kept). */
export function scopeDomainsOf(scope: { kind?: string; value: string }[]): string[] {
  const out = new Set<string>();
  for (const s of scope || []) {
    const v = (s?.value || "").trim();
    if (!v) continue;
    if (s.kind === "cidr" || /^[0-9.]+(\/\d+)?$/.test(v)) { out.add(v); continue; }
    const d = baseDomain(v);
    if (d) out.add(d);
  }
  return [...out];
}
/** In-scope domains with no registered target touching them — the breadth blind spots.
 *  A CIDR scope entry is special: baseDomain() can't round-trip it (10.10.50.0/28 → 10.10.50.0),
 *  so a range is "touched" when a target names the range itself or lists any IP inside it — never by
 *  the plain-domain string match, which no target could satisfy. */
export function scopeGapOf(scopeDomains: string[], targets: { hosts?: string[] }[]): string[] {
  const touched = new Set<string>();
  const hosts: string[] = [];
  for (const t of targets || []) for (const h of t.hosts || []) { touched.add(baseDomain(h)); hosts.push(h); }
  const isCidr = (d: string) => /\/\d+$/.test(d);
  return scopeDomains.filter((d) => {
    if (touched.has(d)) return false;
    if (isCidr(d)) return !hosts.some((h) => h === d || ipInCidr(h, d) || ipInCidr(baseDomain(h), d));
    return true;
  });
}

// ---- discovery-artifact rule (simplified) ----
// A "clean" result on a discovery class must show WHAT was enumerated — a tool/wordlist and a
// count — so a weak model can't mark discovery done after one probe. Deterministic, no model call.
export const DISCOVERY_CLASSES = ["subdomains", "resolve_probe", "ports", "wayback", "js_secrets", "route_discovery"];
export function isDiscoveryClass(k: string): boolean { return DISCOVERY_CLASSES.includes(k); }
const DISCOVERY_METHOD = /\b(ffuf|feroxbuster|gobuster|dirsearch|dirb|wfuzz|katana|gospider|hakrawler|gau|waybackurls|subfinder|amass|assetfinder|findomain|dnsx|puredns|massdns|nmap|naabu|masscan|httpx|trufflehog|gitleaks|grep|curl|wordlist|cdx|crawl|brute|fuzz|paths?|routes?|endpoints?|params?|parameters?|files?|subdomains?|hosts?|ports?|entries|urls?|dirs?|directories)\b/i;
/** True if the evidence for a clean discovery result names a method/scale and a number. */
export function discoveryEvidenceOk(evidence: string | undefined): boolean {
  const e = (evidence ?? "").trim();
  return e.length >= 12 && /\d/.test(e) && DISCOVERY_METHOD.test(e);
}

// Route & content discovery IS a crawl + a content brute-force: closing it "clean" means you actually
// CRAWLED the app (katana) and BRUTE-FORCED its paths (ffuf / dirb / ...), not that you walked a short
// curated list. The evidence must name such a tool and a count — operator_probe_paths alone is not it.
const CRAWL_BRUTE_METHOD = /\b(katana|ffuf|feroxbuster|gobuster|dirsearch|dirb|wfuzz|gospider|hakrawler|gau|waybackurls|crawl(?:ed|ing|er)?|brute[- ]?forc\w*|fuzz\w*|spider\w*)\b/i;
export function routeDiscoveryEvidenceOk(evidence: string | undefined): boolean {
  const e = (evidence ?? "").trim();
  return e.length >= 12 && /\d/.test(e) && CRAWL_BRUTE_METHOD.test(e);
}

// Misconfiguration / exposure is closed "clean" only after an exposure scan actually ran against the
// app — nuclei's exposure/misconfig/CVE templates, or an equivalent sweep of the usual exposed
// artifacts — with a count. A bare "looked, nothing found" is not proof a scan happened.
const EXPOSURE_METHOD = /\b(nuclei|exposures?|templates?|misconfig\w*|cve-\d|\.env|\.git|actuator|swagger|openapi|phpinfo|server-status|backup|\.ds_store|web\.config|wp-config)\b/i;
export function misconfigEvidenceOk(evidence: string | undefined): boolean {
  const e = (evidence ?? "").trim();
  return e.length >= 12 && /\d/.test(e) && EXPOSURE_METHOD.test(e);
}

// ---- cross-target chain hints (a chain perceptor, as a handful of rules) ----
// Pure analysis of the registered targets: shared stacks, one IdP, dev↔prod pairs, and a finding
// on one member of a cluster. Surfaced in the correlation nudge so a weak model sees the links.
export interface HintTarget { name: string; tech?: string; note?: string; hosts?: string[]; cells?: { class: string; outcome: string }[]; }
const STACK_VOCAB = ["typo3", "wordpress", "drupal", "joomla", "magento", "shopify", "woocommerce", "prestashop", "opencart",
  "django", "flask", "rails", "laravel", "symfony", "spring", "struts", "express", "asp.net", "sharepoint", "sitecore", "aem",
  "confluence", "jira", "bitbucket", "gitlab", "jenkins", "grafana", "kibana", "elasticsearch", "kong", "keycloak", "wso2",
  "tomcat", "weblogic", "jboss", "coldfusion", "moodle", "mediawiki", "nextcloud", "owncloud", "citrix", "fortinet",
  "signalen", "statuspage", "zabbix", "nagios", "sonarqube", "phpmyadmin", "cpanel", "plesk", "strapi", "ghost", "craft",
  "umbraco", "dotnetnuke", "liferay", "hybris", "bigcommerce", "salesforce"];
const IDP_VOCAB = ["saml", "oidc", "oauth", "sso", "keycloak", "okta", "auth0", "onelogin", "pingfederate", "ping identity",
  "adfs", "azure ad", "entra", "shibboleth", "cognito", "digid", "eherkenning", "gluu", "forgerock", "jumpcloud"];
const hitTokens = (vocab: string[], s: string) => { const l = (s || "").toLowerCase(); return vocab.filter((v) => l.includes(v)); };
const DEV_HOST = /(^|[.\-_/])(dev|develop|development|staging|stage|test|uat|qa|sandbox|preprod|pre-prod|demo)([.\-_/]|$)/i;

export function correlationHints(targets: HintTarget[]): string[] {
  const hints: string[] = [];
  const nameList = (ns: string[]) => `${ns.slice(0, 3).join(", ")}${ns.length > 3 ? ` +${ns.length - 3}` : ""}`;
  // shared stack / platform
  const stack = new Map<string, string[]>();
  for (const t of targets) for (const tok of hitTokens(STACK_VOCAB, t.tech || "")) { const a = stack.get(tok) || []; a.push(t.name); stack.set(tok, a); }
  for (const [tok, names] of stack) if (new Set(names).size >= 2)
    hints.push(`${new Set(names).size} targets share ${tok.toUpperCase()} (${nameList([...new Set(names)])}) — a bug in one likely replays across all; build the test once and sweep the cluster.`);
  // shared identity provider
  const idp = new Map<string, string[]>();
  for (const t of targets) for (const tok of hitTokens(IDP_VOCAB, `${t.tech || ""} ${t.note || ""}`)) { const a = idp.get(tok) || []; a.push(t.name); idp.set(tok, a); }
  for (const [tok, names] of idp) if (new Set(names).size >= 2)
    hints.push(`${new Set(names).size} targets use ${tok.toUpperCase()} (${nameList([...new Set(names)])}) — try one account across apps, cross-app session reuse, and redirect_uri/RelayState/IdP confusion.`);
  // dev ↔ prod
  const devHosts = targets.flatMap((t) => (t.hosts || []).filter((h) => DEV_HOST.test(h)));
  if (devHosts.length) hints.push(`Non-production hosts in scope (${nameList(devHosts)}) — try credentials, tokens or data from them against their production siblings, and look for debug/verbose modes left on.`);
  // a finding on one member of a shared-stack cluster → replay it
  for (const t of targets) {
    const found = (t.cells || []).filter((c) => c.outcome === "found").map((c) => c.class);
    if (!found.length) continue;
    const toks = hitTokens(STACK_VOCAB, t.tech || "");
    const siblings = targets.filter((o) => o.name !== t.name && hitTokens(STACK_VOCAB, o.tech || "").some((x) => toks.includes(x))).map((o) => o.name);
    if (siblings.length) hints.push(`You confirmed ${found.join("/")} on "${t.name}" — ${nameList(siblings)} share its stack, so replay it there.`);
  }
  return hints.slice(0, 6);
}

export type GateKind = "recon" | "recon_ingest" | "sweep" | "recon_complete" | "explore" | "testing" | "depth" | "host_depth" | "scope" | "correlation";
export interface GateDecision { phase: Phase; blocked: boolean; kind?: GateKind; focus?: string; message?: string; }

/**
 * Decide, when the agent tries to finish, whether coverage lets it — and if not, what the
 * single concrete next step is. Never traps: the orchestrator caps how many times it pushes
 * back, and a genuinely-stuck class can be closed with an `na` cell and a reason.
 */
export function coverageGate(st: PlanState, opts: { correlationNudged?: boolean; hints?: string[] } = {}): GateDecision {
  const phase = derivePhase(st);
  if (phase === "recon") {
    const bits: string[] = [];
    if (st.reconPending.length) {
      bits.push(`finish recon coverage — still pending: ${st.reconPending.join(", ")}. Record each on target "${RECON_TARGET}" with operator_coverage_record (clean with evidence, or na with a reason)`);
    }
    if (st.targets.length === 0) {
      bits.push(`group the live in-scope apps you found into targets with operator_target_add — one per application or per cluster of like apps, not one per raw host`);
    }
    return { phase, blocked: true, kind: "recon", message: `Recon is not complete. ${bits.join("; and ")}.` };
  }
  // SURFACING: recon is done on paper, but the hosts it found have to live in the asset graph, not a
  // scratch file. On a large scope the agent can resolve thousands of names and hundreds of live
  // hosts yet record only a couple dozen as assets — the discovery gets summarised in a sentence and
  // thrown away, invisible to the UI, the report and the frontier. If the agent's own recon claims
  // many hosts but few are recorded as assets, block and make it ingest them with operator_asset_record.
  const claimed = st.claimedHosts ?? 0;
  const recorded = st.hostAssets ?? 0;
  if (claimed >= RECON_INGEST_MIN && recorded < Math.floor(claimed * RECON_INGEST_FRACTION)) {
    return {
      phase, blocked: true, kind: "recon_ingest",
      message: `Recon found about ${claimed} hosts but only ${recorded} are recorded as assets — the rest are` +
        ` trapped in a scratch file, invisible to the report and to per-host testing. Record every live and` +
        ` resolved in-scope host with operator_asset_record (kind "host", in bulk — one call takes the whole` +
        ` list), so each becomes tracked surface you can browse, cluster and test. Do not collapse hundreds of` +
        ` hosts into a handful of targets and discard the rest: a forgotten dev/staging host or a dangling CNAME` +
        ` is exactly where a subdomain finding hides.`,
    };
  }
  // BREADTH SWEEP: recording a host is not exploring it. On a mass scope the agent enumerates
  // thousands of names, finds hundreds of LIVE hosts, clusters them by tech into a handful of
  // targets — then tests one host per cluster and asserts the rest, so of (say) 2,964 live hosts
  // it actually touches ~80. Hold it to its own live count: it must have sent a real request to at
  // least half the live hosts (operator_sweep touches a whole cluster in one call and attaches the
  // live ones to their target), before the run may finish.
  const liveClaimed = st.claimedLiveHosts ?? 0;
  const touched = st.touchedHosts ?? 0;
  if (liveClaimed >= SWEEP_MIN && touched < Math.floor(liveClaimed * SWEEP_FRACTION)) {
    return {
      phase, blocked: true, kind: "sweep",
      message: `Recon found ${liveClaimed} live hosts but you have only sent a request to ${touched} of them —` +
        ` you have explored the perimeter, not the applications. Breadth IS the work on a scope this size. Sweep` +
        ` every live host with operator_sweep: it probes each host in a cluster in one call, records per-host` +
        ` status/title/tech, attaches the live ones to their target, and flags the ones that match your check` +
        ` (run it with check "probe" to triage, then "path"/"contains" for cluster-wide checks like` +
        ` /server-status or the stack's known endpoints). Clustering is a lens for deciding WHAT to test, not a` +
        ` reason to leave hosts unprobed. Then deep-dive the interesting hits.`,
    };
  }
  // DETERMINISTIC RECON-COMPLETE: the agent believes recon is done (we are past the recon phase). Hold
  // it to a checkable standard, not its word. Two claims operator CAN verify from the ledger:
  //  (1) A declared IP RANGE is finite, so "I found the hosts" is checkable: a CIDR with no recon landing
  //      in it (no in-range asset, no recon cell naming it) was never scanned. All IPs, deterministically.
  //  (2) A LIVE host is one recon proved reachable; it must be identified as part of some application. A
  //      live host that belongs to no target is a reachable box you found and will never test — all apps found.
  const unscanned = st.unscannedRanges ?? [];
  if (unscanned.length) {
    const show = unscanned.slice(0, 6).join(", ") + (unscanned.length > 6 ? `, and ${unscanned.length - 6} more` : "");
    return {
      phase, blocked: true, kind: "recon_complete",
      message: `Recon is not complete: ${unscanned.length} declared IP ${unscanned.length === 1 ? "range has" : "ranges have"} no recon landing — ${show}. A range is finite, so "all hosts found" is checkable, and these were not scanned. Enumerate every IP in each (resolve + a port/liveness scan), record the live hosts with operator_asset_record (kind "host"/"ip"), and note the scan on "${RECON_TARGET}" with operator_coverage_record (ports / resolve_probe) citing the range and counts, e.g. "10.0.0.0/24: 256 scanned, 12 up". Don't finish while a whole declared range is unscanned.`,
    };
  }
  const unassigned = st.unassignedLiveHosts ?? 0;
  if (unassigned >= RECON_COMPLETE_MIN) {
    return {
      phase, blocked: true, kind: "recon_complete",
      message: `Recon is not complete: ${unassigned} live host(s) belong to no application. A host recon proved reachable but left in no target is one you found and will never test — exactly the forgotten dev/staging box or dangling service where a finding hides. Assign every live host to a target: operator_sweep attaches the live hosts it probes automatically, or use operator_target_add / operator_target_hosts to cluster them. If a reachable host genuinely has no app worth testing, still register a target for it and note why. Every reachable host must belong to an application before the run moves on.`,
    };
  }
  // BROWSER BREADTH: recording and HTTP-probing a host is not SEEING it. Every bound live host must be
  // opened in a browser once — a screenshot + the rendered DOM/XHR — which is how a text model perceives
  // the app. operator drives this deterministically (operator_explore_hosts fans a headless visit across
  // a cluster's hosts), so hold the run until each cluster's live hosts are explored (a margin for dead
  // ones, which still record as explored). This is the fix for "thousands of hosts, a handful seen".
  const unexplored = st.targets.filter((t) => (t.liveHosts ?? 0) >= EXPLORE_MIN && (t.explored ?? 0) < Math.ceil((t.liveHosts ?? 0) * EXPLORE_FRACTION));
  if (unexplored.length) {
    const show = unexplored.slice(0, 6).map((t) => `${t.name} (${t.explored ?? 0}/${t.liveHosts})`).join(", ") + (unexplored.length > 6 ? `, and ${unexplored.length - 6} more` : "");
    return {
      phase, blocked: true, kind: "explore",
      message: `Breadth is not done: ${unexplored.length} cluster(s) have live hosts that were never opened in a browser — ${show}. ` +
        `HTTP-probing a host is not exploring it; a screenshot and the rendered DOM/XHR is how operator actually sees each app, ` +
        `and it is where unlinked routes, SPAs and per-host differences show up. Run operator_explore_hosts on each: operator ` +
        `fans a headless visit across EVERY live host itself (one screenshot + probe each) and a deep crawl once per distinct app, ` +
        `resumable and bounded, so you are not hand-opening them one by one. Don't finish while live hosts have never been seen.`,
    };
  }
  if (phase === "testing") {
    const stillPending = st.targets.filter((t) => t.pending.length > 0);
    const next = stillPending[0]!;
    return {
      phase, blocked: true, kind: "testing", focus: next.id,
      message: `Not done — ${stillPending.length} of ${st.targets.length} target(s) still have uncovered checks. ` +
        `Next: "${next.name}" — cover ${next.pending.join(", ")}. Test each, then operator_coverage_record it ` +
        `(clean with evidence, found linked to a finding, or na with a reason). operator_plan_get shows the full board.`,
    };
  }
  // DEPTH FLOOR: the checklist is filled, but some apps were barely touched — registered and checked
  // off without real interaction. A cell is a claim; real requests or a browser map are the proof.
  // This is the core of the perimeter-not-apps failure: 16 targets, 30 requests, 0 browser opens.
  const thin = st.targets.filter((t) => claimsTested(t) && !depthReached(t));
  if (thin.length) {
    const show = thin.slice(0, 8).map((t) => t.name).join(", ") + (thin.length > 8 ? `, and ${thin.length - 8} more` : "");
    return {
      phase, blocked: true, kind: "depth",
      message: `${thin.length} app(s) are marked covered but barely tested — fewer than ${DEPTH_MIN_EXCHANGES} real` +
        ` requests each and never opened in a browser: ${show}. Registering a target is the START of work on it, not` +
        ` the finish. For each: open it with operator_browser_map, map its real functionality and objects with` +
        ` operator_app_map, and exercise its actual features with real inputs and real identities. A checklist filled` +
        ` from the front door with a couple of curls is not coverage — that is how a scan finds only the perimeter.`,
    };
  }
  // PER-HOST DEPTH: the representative is mapped and the cluster checklist is filled, but a cluster
  // is many hosts and depth so far reached one of them. The host is the unit: for every cluster with
  // >= HOST_DEPTH_MIN live hosts, each host must have the mechanical battery classes executed against
  // it — not inherited from a neighbour. This is where the "tested one WordPress of 46, asserted the
  // rest" failure is caught: the unpatched one, the dev host with debug on, the one extra exposed
  // file hide on a host that was only swept, never battered. operator_battery runs one class across a
  // whole cluster in one call; a class genuinely N/A cluster-wide closes with an na cell.
  const hostGaps = st.targets.flatMap((t) => hostDepthGaps(t));
  if (hostGaps.length) {
    const g = hostGaps[0]!;
    const show = hostGaps.slice(0, 6).map((x) => `${x.name} — ${x.cls}: ${x.done}/${x.total} hosts`).join("; ")
      + (hostGaps.length > 6 ? `; and ${hostGaps.length - 6} more` : "");
    const anom = st.targets.reduce((n, t) => n + (t.anomalies ?? 0), 0);
    return {
      phase, blocked: true, kind: "host_depth", focus: g.id,
      message: `Depth is still per-cluster, not per-host. Every live host owes the mechanical checklist, and ` +
        `${hostGaps.length} class(es) are still un-run on some of a cluster's hosts: ${show}. Run operator_battery ` +
        `to execute the derived check for that class across the remaining hosts — it hits a whole cluster in one ` +
        `call, records per-host status/title/tech and outcome, and flags any host that answers differently. ` +
        `Testing one host and asserting its neighbours is the exact gap: the unpatched version, the forgotten dev ` +
        `host, the one extra exposed file live on the host you skipped. Deep classes (auth, access control, SSRF, ` +
        `business logic) you work on a representative and on any flagged host` +
        (anom ? ` — ${anom} host(s) already flagged anomalous; deep-dive those individually` : "") +
        `. A class truly N/A across the cluster: close it with an na cell and a reason.`,
    };
  }
  // scope breadth: registered targets are all covered, but whole in-scope domains have no target.
  // Veto the finish and point at the untouched domains — the model under-registered the surface.
  const gap = st.scopeGap ?? [];
  if (gap.length) {
    const show = gap.slice(0, 8).join(", ") + (gap.length > 8 ? `, and ${gap.length - 8} more` : "");
    return {
      phase, blocked: true, kind: "scope",
      message: `Scope not fully reached — ${gap.length} in-scope ${gap.length === 1 ? "domain has" : "domains have"} no ` +
        `target yet: ${show}. Enumerate each (subdomains + live-host probe) and register every live in-scope app as a ` +
        `target with operator_target_add. If a domain genuinely has no reachable in-scope app, still add one target for ` +
        `it and note what you enumerated. Don't finish while whole in-scope domains are untested.`,
    };
  }
  // correlation: every target covered. Push once toward chaining, then allow the finish through.
  if (!opts.correlationNudged) {
    const leads = opts.hints && opts.hints.length
      ? `\nDeterministic cross-target leads to chase first:\n${opts.hints.map((h) => `  - ${h}`).join("\n")}`
      : "";
    return {
      phase, blocked: true, kind: "correlation",
      message: `Every target is covered. Before finishing, do the correlation pass: operator_plan_get shows what you ` +
        `learned per target — look across them for shared stacks, one SSO/IdP, reused credentials, dev↔prod pairs, and ` +
        `chain anything that combines into more impact with operator_chain_record.${leads}\nReply DONE again once nothing is left to chain.`,
    };
  }
  return { phase, blocked: false };
}
