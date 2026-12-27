// Machine- and human-readable exports of a session's findings, so a run can
// leave the UI: SARIF 2.1.0 for CI / GitHub code scanning, and a Markdown
// pentest report to hand to a human. Both are pure functions of the session row
// and its finding rows (no DB, no I/O) so they are trivial to test; the server
// feeds them store.getSession + store.boardOf().findings.
import { VERSION } from "./version.ts";

export interface FindingLike {
  id: string;
  severity: string;
  detail: string;
  impact?: string | null;
  reproduce?: string | null;
  command?: string | null;
  output?: string | null;
  request?: string | null;
  response?: string | null;
  created_at?: number;
  verify_json?: string | null;
  dup_of?: string | null;
}
/** Parse the stored verification verdict; returns status "verified" | "refuted" | "unverified". */
export function verifyOf(f: FindingLike): { status: string; detail: string } {
  if (f.verify_json) { try { const v = JSON.parse(f.verify_json); return { status: v.status || "unverified", detail: v.detail || "" }; } catch { /* fall through */ } }
  return { status: "unverified", detail: "" };
}
const VERIFY_BADGE: Record<string, string> = { verified: "✓ verified", refuted: "✗ not verified", unverified: "unverified" };
export interface SessionLike {
  id: string;
  title?: string;
  goal_text?: string;
  scope_json?: string;
  steps?: number;
  cost_usd?: number;
  created_at?: number;
  ended_at?: number | null;
}

const SEV_ORDER: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
const sevKey = (s: string) => (s || "info").toLowerCase();
/** First non-empty line of the detail — the finding's de-facto title. */
export function title(f: FindingLike): string {
  const line = (f.detail || "").split("\n").map((s) => s.trim()).find(Boolean) || "Finding";
  return line.length > 120 ? line.slice(0, 117) + "…" : line;
}
/** A stable-ish rule id from the title, so the same class of bug lands under one SARIF rule. */
export function slug(s: string): string {
  return (s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60)) || "finding";
}
/** The first URL mentioned in the evidence — the black-box "location" of the finding. */
export function locationOf(f: FindingLike): string {
  const hay = `${f.command || ""}\n${f.request || ""}\n${f.detail || ""}\n${f.reproduce || ""}`;
  const m = hay.match(/https?:\/\/[^\s"'`)<>]+/);
  return m ? m[0] : "";
}
// SARIF severity level + the numeric security-severity GitHub sorts by.
const LEVEL: Record<string, string> = { critical: "error", high: "error", medium: "warning", low: "note", info: "note" };
const SECSEV: Record<string, string> = { critical: "9.5", high: "8.0", medium: "5.5", low: "3.0", info: "1.0" };

/** SARIF 2.1.0 log for a session's findings (uploadable to GitHub code scanning). */
export function toSarif(session: SessionLike, findings: FindingLike[], version = VERSION): unknown {
  const rules = new Map<string, any>();
  const results = findings.filter((f) => !f.dup_of).map((f) => {
    const sev = sevKey(f.severity);
    const t = title(f);
    const ruleId = "operator/" + slug(t);
    if (!rules.has(ruleId)) {
      rules.set(ruleId, {
        id: ruleId,
        name: slug(t).replace(/-/g, "_"),
        shortDescription: { text: t },
        defaultConfiguration: { level: LEVEL[sev] || "note" },
        properties: { tags: ["security"], "security-severity": SECSEV[sev] || "1.0" },
      });
    }
    const ver = verifyOf(f);
    const msg = [f.detail, f.impact ? `Impact: ${f.impact}` : "", f.reproduce ? `Reproduce: ${f.reproduce}` : "",
      `Verification: ${VERIFY_BADGE[ver.status] || ver.status}${ver.detail ? ` — ${ver.detail}` : ""}`]
      .filter(Boolean).join("\n\n");
    const uri = locationOf(f) || session.id;
    return {
      ruleId,
      level: LEVEL[sev] || "note",
      message: { text: msg || t },
      locations: [{ physicalLocation: { artifactLocation: { uri } } }],
      partialFingerprints: { operatorFindingId: f.id },
      properties: { severity: sev, verification: ver.status },
    };
  });
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: {
        name: "operator",
        informationUri: "https://github.com/zzzteph/operator",
        version,
        rules: [...rules.values()],
      } },
      automationDetails: { id: `operator/${session.id}` },
      results,
    }],
  };
}

function scopeLine(session: SessionLike): string {
  try {
    const entries = JSON.parse(session.scope_json || "[]") as { value?: string }[];
    const vals = entries.map((e) => e.value).filter(Boolean);
    return vals.length ? vals.join(", ") : "—";
  } catch { return "—"; }
}
const fence = (s: string) => "```\n" + s.replace(/```/g, "ʼʼʼ").trimEnd() + "\n```";

/** A Markdown pentest report: summary table + each finding with its evidence. */
export function toReport(session: SessionLike, findings: FindingLike[], version = VERSION): string {
  const merged = findings.filter((f) => f.dup_of).length;
  const unique = findings.filter((f) => !f.dup_of);
  const sorted = [...unique].sort((a, b) => (SEV_ORDER[sevKey(b.severity)] || 0) - (SEV_ORDER[sevKey(a.severity)] || 0));
  const bySev: Record<string, number> = {};
  for (const f of unique) bySev[sevKey(f.severity)] = (bySev[sevKey(f.severity)] || 0) + 1;
  const ver = { verified: 0, refuted: 0, unverified: 0 };
  for (const f of unique) { const s = verifyOf(f).status; (ver as any)[s] = ((ver as any)[s] || 0) + 1; }
  const precision = ver.verified + ver.refuted > 0 ? Math.round((ver.verified / (ver.verified + ver.refuted)) * 100) : null;
  const when = session.ended_at || session.created_at;
  const date = when ? new Date(when).toISOString().slice(0, 10) : "";

  const out: string[] = [];
  out.push(`# Penetration test report — ${session.title || session.id}`);
  out.push("");
  if (session.goal_text) out.push(`**Goal:** ${session.goal_text}`);
  out.push(`**Scope:** ${scopeLine(session)}`);
  const meta = [date && `Generated ${date}`, `operator v${version}`,
    session.steps != null && `${session.steps} steps`,
    session.cost_usd != null && `$${Number(session.cost_usd).toFixed(2)}`].filter(Boolean).join(" · ");
  out.push(`_${meta}_`);
  out.push("");
  out.push("## Summary");
  out.push("");
  if (!unique.length) {
    out.push("No findings were recorded for this session.");
  } else {
    out.push("| Severity | Count |");
    out.push("| --- | --- |");
    for (const s of ["critical", "high", "medium", "low", "info"]) if (bySev[s]) out.push(`| ${s} | ${bySev[s]} |`);
    out.push(`| **Total (unique)** | **${unique.length}** |`);
    out.push("");
    const verLine = `**Verification:** ${ver.verified} verified, ${ver.refuted} not verified, ${ver.unverified} unverified` +
      (precision != null ? ` — precision ${precision}% (verified ÷ checked)` : "") +
      (merged ? ` · ${merged} duplicate${merged === 1 ? "" : "s"} merged` : "");
    out.push(verLine);
    out.push("");
    out.push("## Findings");
    let n = 0;
    for (const f of sorted) {
      n++;
      const vb = VERIFY_BADGE[verifyOf(f).status] || "";
      out.push("");
      out.push(`### ${n}. [${sevKey(f.severity).toUpperCase()}] ${title(f)}${vb ? `  — ${vb}` : ""}`);
      const loc = locationOf(f);
      if (loc) out.push(`**Location:** ${loc}`);
      out.push("");
      out.push(f.detail || "");
      if (f.impact) { out.push(""); out.push(`**Impact:** ${f.impact}`); }
      if (f.reproduce) { out.push(""); out.push(`**Reproduce:** ${f.reproduce}`); }
      const vv = verifyOf(f);
      if (vv.detail) { out.push(""); out.push(`**Verification:** ${VERIFY_BADGE[vv.status] || vv.status} — ${vv.detail}`); }
      if (f.command) { out.push(""); out.push("**Command:**"); out.push(fence(f.command)); }
      if (f.output) { out.push(""); out.push("**Output:**"); out.push(fence((f.output || "").slice(0, 4000))); }
    }
  }
  out.push("");
  return out.join("\n");
}
