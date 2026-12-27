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
import { isEndpointName } from "./spec.ts";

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
  // A non-empty scope marks a CONCRETE intent anchored to one endpoint/object/feature (e.g. the
  // endpoint "GET /api/products", or "obj:orderId"). Concrete intents are breadth: a single
  // class-level coverage cell must NOT clear them (store.syncIntents only auto-closes scope===""),
  // so the agent has to work — or explicitly close — each one. "" = a generic/class/recon intent.
  scope: string;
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
const ENDPOINT_CAP = 14; // most per-endpoint intents to mint per (target × class) — bounds a huge spec

// A privileged / internal path prefix — an endpoint here is worth an explicit authz check.
const PRIV_PATH = /(^|\/)(admin|internal|actuator|manage|console|sudo|root|debug|private|system|staff|backoffice)(\/|$|\b)/i;
// A path segment that is an id placeholder ({id}, :id) — marks an endpoint worth an IDOR check.
const PATH_ID = /\{[^}]*\}|(^|\/):[A-Za-z_]/;

type Mk = (title: string, rationale: string, opts?: { bump?: number; scope?: string }) => DerivedIntent;

/** One per-endpoint intent for a class, or null when the endpoint doesn't admit that class.
 *  `f` is an app-map feature whose name is an ingested endpoint ("METHOD path"). */
function endpointIntent(cls: string, f: FrontierFeature, mk: Mk): DerivedIntent | null {
  const name = f.name;
  const method = name.split(" ", 1)[0] ?? "";
  const path = name.slice(method.length + 1);
  const text = `${name} ${f.note ?? ""}`;
  const takesInput = /params:/i.test(f.note ?? "") || /^(POST|PUT|PATCH|GRAPHQL)/.test(name);
  const scope = name; // the endpoint IS the scope
  switch (cls) {
    case "injection":
      return takesInput
        ? mk(`Fuzz every input of ${name} for injection (SQLi/XSS/SSTI/cmd/NoSQL)`,
            `Endpoint takes input — hit each parameter and watch for reflection, errors and time delays.`, { bump: 4, scope })
        : null;
    case "access_control":
      return PATH_ID.test(path) || (method === "GRAPHQL" && /\bid\b|Id|params:/i.test(f.note ?? ""))
        ? mk(`Test IDOR/BOLA on ${name}`,
            `Id-bearing endpoint — request it as another user and swap the id/owner; BOLA is the most common high-impact web bug.`, { bump: 6, scope })
        : null;
    case "ssrf":
      return SSRF_FEAT.test(text)
        ? mk(`Test SSRF via ${name}`, `Endpoint takes or fetches a URL — point it at internal/metadata endpoints and watch outbound behaviour.`, { bump: 4, scope })
        : null;
    case "authn_authz":
      return PRIV_PATH.test(path) || /^GRAPHQL mutation/.test(name)
        ? mk(`Check authorization on ${name} (unauth access / BFLA / method bypass)`,
            `Privileged/state-changing endpoint — reach it with a low-priv token, no token, and an unexpected method.`, { bump: 5, scope })
        : null;
    case "business_logic":
      return LOGIC_FEAT.test(text)
        ? mk(`Abuse the business flow at ${name} (replay, race, negative/overflow values, skipped steps)`,
            `State-changing flow — logic bugs here (price/quota/ownership) are high impact and scanners miss them.`, { bump: 3, scope })
        : null;
    default:
      return null; // misconfig / known_cve / route_discovery have no per-endpoint derivation
  }
}

/** Concrete, SCOPED intents for (target × class): per-endpoint (spec-ingested), per-object (IDOR),
 *  and human-named feature intents. Derived from the MAP, independent of coverage — they persist
 *  until each is worked or closed, which is the breadth the frontier drives. One class coverage
 *  cell must NOT wipe them (store.syncIntents only auto-closes scope===""). Empty when the map has
 *  nothing for this class. */
function concreteIntents(t: FrontierTarget, cls: string): DerivedIntent[] {
  const base = CLASS_PRIORITY[cls] ?? 30;
  const out: DerivedIntent[] = [];
  const objs = cap(t.objects, 8);
  const allFeats = (t.features ?? []).filter((f) => f?.name);
  const endpoints = allFeats.filter((f) => isEndpointName(f.name));
  const human = allFeats.filter((f) => !isEndpointName(f.name)).map((f) => f.name);
  const mk: Mk = (title, rationale, opts = {}) =>
    ({ targetId: t.id, cls, title, rationale, priority: base + (opts.bump ?? 0), scope: opts.scope ?? "" });

  // Per-endpoint intents from the ingested spec (bounded) — the fact-grained surface.
  let n = 0;
  for (const f of endpoints) {
    if (n >= ENDPOINT_CAP) break;
    const it = endpointIntent(cls, f, mk);
    if (it) { out.push(it); n++; }
  }
  // Object / human-feature intents (what the agent mapped by hand).
  if (cls === "access_control") {
    for (const o of objs)
      out.push(mk(`Test IDOR/BOLA on ${objLabel(o)} in ${t.name}`,
        `Object from the app map — request it as another user and swap the id/owner; BOLA is the most common high-impact web bug.`, { bump: 6, scope: `obj:${objLabel(o)}` }));
  } else if (cls === "injection") {
    for (const f of cap(human.filter((f) => INJECT_FEAT.test(f)), 4))
      out.push(mk(`Test injection (SQLi/XSS/SSTI/cmd) in the "${f}" feature of ${t.name}`,
        `Input-handling feature — fuzz every parameter it takes and watch for reflection, errors and time delays.`, { bump: 4, scope: `feat:${f}` }));
  } else if (cls === "ssrf") {
    for (const f of cap(human.filter((f) => SSRF_FEAT.test(f)), 3))
      out.push(mk(`Test SSRF via the "${f}" feature of ${t.name}`,
        `Feature takes or fetches a URL — point it at internal/metadata endpoints and watch outbound behaviour.`, { bump: 4, scope: `feat:${f}` }));
  } else if (cls === "business_logic") {
    for (const f of cap(human.filter((f) => LOGIC_FEAT.test(f)), 3))
      out.push(mk(`Abuse the "${f}" business flow of ${t.name} (replay, race, negative/overflow values, skipped steps)`,
        `State-changing flow — logic bugs here (price/quota/ownership) are high impact and scanners miss them.`, { bump: 3, scope: `feat:${f}` }));
  }
  return out;
}

/** Generic, UNSCOPED intents for an uncovered class: the cover-the-class reminder, plus the
 *  one-per-target auth-surface intent. These clear when the class gets a coverage cell (scope ""),
 *  so a thin map still surfaces the class and the frontier can't trap. */
function genericIntents(t: FrontierTarget, cls: string): DerivedIntent[] {
  const base = CLASS_PRIORITY[cls] ?? 30;
  const out: DerivedIntent[] = [];
  const mk: Mk = (title, rationale, opts = {}) =>
    ({ targetId: t.id, cls, title, rationale, priority: base + (opts.bump ?? 0), scope: opts.scope ?? "" });
  if (cls === "authn_authz") {
    const walled = t.authState === "auth_wall" || t.authState === "unauthenticated" || t.authState === "unknown";
    out.push(mk(`Work the auth surface of ${t.name}: login, SSO/OAuth redirect_uri, registration, password-reset, token/session handling`,
      walled ? `App is login-gated — getting in (or finding the flow's own bugs) unlocks the whole surface.`
             : `Exercise session, token and SSO handling for fixation, confusion and takeover.`, { bump: 6 }));
  }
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
      rationale: `Discovery floor — record it on "${RECON_TARGET}" with operator_coverage_record.`, priority: 30, scope: "" });
  // Breadth blind spots — in-scope domains with no target yet.
  for (const d of cap(input.scopeGap, 10))
    out.push({ targetId: "", cls: "", title: `Enumerate ${d} and register its live apps as targets`,
      rationale: `In-scope domain with no target — whole surface untested; subdomain + live-host probe, then operator_target_add.`, priority: 60, scope: "" });
  // The real work. Concrete intents come from the MAP for EVERY class (so a covered class's
  // per-endpoint/object leads persist — breadth); the generic cover-the-class intent comes only
  // for classes still PENDING (so coverage clears it). This split is what stops one bug in a class
  // from marking the whole class done.
  for (const t of input.targets ?? []) {
    const pending = new Set(t.pending ?? []);
    for (const c of APP_CLASSES) {
      out.push(...concreteIntents(t, c.key));
      if (pending.has(c.key)) out.push(...genericIntents(t, c.key));
    }
  }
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
