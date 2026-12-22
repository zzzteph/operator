/**
 * plan — the coverage ledger's pure logic: the checklist of risk classes a run must
 * cover, and the gate that decides whether the run may finish or must keep going.
 *
 * Idea borrowed (simplified) from artex's coverage ledger / frontier gate: track every
 * surface against a fixed set of risk classes, record each — INCLUDING negative results,
 * so "no finding" is never confused with "not tested" — and refuse to end the run while
 * cells are still uncovered. Unlike artex there is no separate planner model or agent
 * swarm: operator keeps the ledger as external memory for the one OpenCode agent and a
 * single gate (finishGate's bigger sibling) keeps it moving to the next target.
 *
 * The phase is DERIVED from coverage, never stored: recon until the recon checklist is
 * done and apps are registered as targets, then testing until every target is covered,
 * then correlation. Pure and unit-tested; no I/O here.
 */
export type Phase = "recon" | "testing" | "correlation";
export type Outcome = "clean" | "found" | "na"; // a recorded cell; absence of a cell = pending

export interface RiskClass { key: string; label: string; }

// Recon checklist — the must-do discovery floor (artex "recon_surface"). Global, recorded
// once against the virtual target "recon".
export const RECON_CLASSES: RiskClass[] = [
  { key: "subdomains", label: "Subdomain enumeration (passive + brute)" },
  { key: "resolve_probe", label: "Resolve & probe for live hosts/apps" },
  { key: "ports", label: "Port & service scan" },
  { key: "wayback", label: "Historical URLs (Wayback / CDX)" },
  { key: "js_secrets", label: "JS / static assets / leaked secrets" },
  { key: "cluster", label: "Fingerprint & group hosts into apps" },
];

// Per-app checklist — the must-attempt classes for each registered target (artex "web_api"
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
}
export interface PlanState {
  reconPending: string[];     // recon class keys still uncovered
  targets: TargetCoverage[];  // real targets (recon excluded)
}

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

export interface GateDecision { phase: Phase; blocked: boolean; focus?: string; message?: string; }

/**
 * Decide, when the agent tries to finish, whether coverage lets it — and if not, what the
 * single concrete next step is. Never traps: the orchestrator caps how many times it pushes
 * back, and a genuinely-stuck class can be closed with an `na` cell and a reason.
 */
export function coverageGate(st: PlanState, opts: { correlationNudged?: boolean } = {}): GateDecision {
  const phase = derivePhase(st);
  if (phase === "recon") {
    const bits: string[] = [];
    if (st.reconPending.length) {
      bits.push(`finish recon coverage — still pending: ${st.reconPending.join(", ")}. Record each on target "${RECON_TARGET}" with operator_coverage_record (clean with evidence, or na with a reason)`);
    }
    if (st.targets.length === 0) {
      bits.push(`group the live in-scope apps you found into targets with operator_target_add — one per application or per cluster of like apps, not one per raw host`);
    }
    return { phase, blocked: true, message: `Recon is not complete. ${bits.join("; and ")}.` };
  }
  if (phase === "testing") {
    const stillPending = st.targets.filter((t) => t.pending.length > 0);
    const next = stillPending[0]!;
    return {
      phase, blocked: true, focus: next.id,
      message: `Not done — ${stillPending.length} of ${st.targets.length} target(s) still have uncovered checks. ` +
        `Next: "${next.name}" — cover ${next.pending.join(", ")}. Test each, then operator_coverage_record it ` +
        `(clean with evidence, found linked to a finding, or na with a reason). operator_plan_get shows the full board.`,
    };
  }
  // correlation: every target covered. Push once toward chaining, then allow the finish through.
  if (!opts.correlationNudged) {
    return {
      phase, blocked: true,
      message: `Every target is covered. Before finishing, do the correlation pass: operator_plan_get shows what you ` +
        `learned per target — look across them for shared stacks, one SSO/IdP, reused credentials, dev↔prod pairs, and ` +
        `chain anything that combines into more impact with operator_chain_record. Reply DONE again once nothing is left to chain.`,
    };
  }
  return { phase, blocked: false };
}
