/**
 * frontier — the exploration-graph planner (pure). ARTEX's planner reads the graph and
 * dispatches intents only for UNCOVERED directions; operator has one agent, so instead we
 * derive a persisted frontier of concrete testing intents from the asset/app map and hand
 * the agent the top of it. This is the fix for the breadth-grind: a finite, ranked, concrete
 * to-do list ("test IDOR on orders#1001", "work the login/SSO surface") beats a class
 * checklist the cheap model answers by scanning everything.
 *
 * Pure: no DB, no I/O. store.syncIntents() feeds it a planView and persists the result;
 * a coverage cell on (target,class) closes that class's intents, so the frontier can't trap.
 */
import { APP_CLASSES, RECON_CLASSES, RECON_TARGET } from "./plan.ts";

export interface FrontierObject { type: string; id?: string }
export interface FrontierFeature { name: string; note?: string }
export interface FrontierTarget {
  id: string;
  name: string;
  authState?: string;
  pending?: string[];                 // uncovered app-class keys
  objects?: FrontierObject[];
  features?: FrontierFeature[];
}
export interface FrontierInput {
  targets: FrontierTarget[];
  reconPending?: string[];
  scopeGap?: string[];
}
export interface DerivedIntent {
  targetId: string;  // "" global, or RECON_TARGET, or a target id
  cls: string;       // class key the intent is anchored to ("" if none)
  title: string;
  rationale: string;
  priority: number;  // higher = test first
}

// How much each risk class is worth testing first. Access control / injection / auth lead;
// the discovery/known classes trail. Recon and breadth sit below concrete app testing.
const CLASS_PRIORITY: Record<string, number> = {
  access_control: 90, injection: 85, authn_authz: 80, ssrf: 70,
  business_logic: 65, misconfig: 50, known_cve: 45, route_discovery: 40,
};
const APP_LABEL = new Map(APP_CLASSES.map((c) => [c.key, c.label]));
const RECON_LABEL = new Map(RECON_CLASSES.map((c) => [c.key, c.label]));

// Feature names that smell like an injection sink, an SSRF sink, or a business-logic flow —
// used only to make the intent concrete ("…in the <feature> feature"), never to gate anything.
const INJECT_FEAT = /search|query|filter|sort|comment|review|message|note|name|title|profile|bio|upload|import|export|report|template|render|preview|render|email|address|tag|label|description/i;
const SSRF_FEAT = /webhook|callback|fetch|import|proxy|url|uri|link|avatar|image|thumbnail|preview|pdf|screenshot|crawl|ssrf|remote|redirect|forward/i;
const LOGIC_FEAT = /cart|checkout|order|payment|pay|price|discount|coupon|voucher|balance|credit|refund|transfer|invite|quota|limit|subscription|plan|upgrade|vote|rate/i;

const cap = <T>(a: T[] | undefined, n: number): T[] => (a ?? []).slice(0, n);
const objLabel = (o: FrontierObject) => `${o.type}${o.id ? `#${o.id}` : ""}`;

/** Expand one (target × uncovered class) into concrete intents using the app map. */
function expand(t: FrontierTarget, cls: string): DerivedIntent[] {
  const base = CLASS_PRIORITY[cls] ?? 30;
  const out: DerivedIntent[] = [];
  const objs = cap(t.objects, 6);
  const feats = (t.features ?? []).map((f) => f.name).filter(Boolean);
  const mk = (title: string, rationale: string, bump = 0): DerivedIntent =>
    ({ targetId: t.id, cls, title, rationale, priority: base + bump });

  if (cls === "access_control" && objs.length) {
    for (const o of objs)
      out.push(mk(`Test IDOR/BOLA on ${objLabel(o)} in ${t.name}`,
        `Object from the app map — request it as another user and swap the id/owner; BOLA is the most common high-impact web bug.`, 6));
  } else if (cls === "injection") {
    const sinks = cap(feats.filter((f) => INJECT_FEAT.test(f)), 4);
    for (const f of sinks)
      out.push(mk(`Test injection (SQLi/XSS/SSTI/cmd) in the "${f}" feature of ${t.name}`,
        `Input-handling feature — fuzz every parameter it takes and watch for reflection, errors and time delays.`, 4));
  } else if (cls === "authn_authz") {
    const walled = t.authState === "auth_wall" || t.authState === "unauthenticated" || t.authState === "unknown";
    out.push(mk(`Work the auth surface of ${t.name}: login, SSO/OAuth redirect_uri, registration, password-reset, token/session handling`,
      walled ? `App is login-gated — getting in (or finding the flow's own bugs) unlocks the whole surface.`
             : `Exercise session, token and SSO handling for fixation, confusion and takeover.`, 6));
  } else if (cls === "ssrf") {
    const sinks = cap(feats.filter((f) => SSRF_FEAT.test(f)), 3);
    for (const f of sinks)
      out.push(mk(`Test SSRF via the "${f}" feature of ${t.name}`,
        `Feature takes or fetches a URL — point it at internal/metadata endpoints and watch outbound behaviour.`, 4));
  } else if (cls === "business_logic") {
    const flows = cap(feats.filter((f) => LOGIC_FEAT.test(f)), 3);
    for (const f of flows)
      out.push(mk(`Abuse the "${f}" business flow of ${t.name} (replay, race, negative/overflow values, skipped steps)`,
        `State-changing flow — logic bugs here (price/quota/ownership) are high impact and scanners miss them.`, 3));
  }
  // Always keep a generic cover-the-class intent so no pending class is left without a frontier
  // item (and so the class still shows up when the app map is thin).
  out.push(mk(`Cover ${APP_LABEL.get(cls) ?? cls} on ${t.name}`,
    `Risk class not yet recorded for this target — test it and record the result with operator_coverage_record.`));
  return out;
}

/** Derive the full set of intents for a session's current graph (uncovered directions only). */
export function deriveIntents(input: FrontierInput): DerivedIntent[] {
  const out: DerivedIntent[] = [];
  // Recon floor — low priority; we want to get to testing.
  for (const k of input.reconPending ?? [])
    out.push({ targetId: RECON_TARGET, cls: k, title: `Recon: ${RECON_LABEL.get(k) ?? k}`,
      rationale: `Discovery floor — record it on "${RECON_TARGET}" with operator_coverage_record.`, priority: 30 });
  // Breadth blind spots — in-scope domains with no target yet.
  for (const d of cap(input.scopeGap, 10))
    out.push({ targetId: "", cls: "", title: `Enumerate ${d} and register its live apps as targets`,
      rationale: `In-scope domain with no target — whole surface untested; subdomain + live-host probe, then operator_target_add.`, priority: 60 });
  // The real work: each target's uncovered classes, expanded with the app map.
  for (const t of input.targets ?? [])
    for (const cls of t.pending ?? []) out.push(...expand(t, cls));
  return out;
}

/** Sort a derived/stored set so the most valuable, most concrete intents come first. */
export function rank<T extends { priority: number; title: string }>(intents: T[]): T[] {
  return [...intents].sort((a, b) => b.priority - a.priority || a.title.localeCompare(b.title));
}

/** Render the top of the frontier as a nudge/summary block (pure; caller supplies rows,
 *  already ranked — this preserves their order and does not re-sort). */
export function formatFrontier(rows: { title: string; rationale?: string }[], n = 5): string {
  return rows.slice(0, n).map((r) => `  • ${r.title}${r.rationale ? `\n      ${r.rationale}` : ""}`).join("\n");
}
