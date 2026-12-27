// src/export.ts — SARIF 2.1.0 + Markdown report are pure functions of a session
// row and its findings. These are DB-free unit tests. Run:
//   OPERATOR_DB=<scratch>/export.db bun run test/export.ts
import { toSarif, toReport, title, slug, locationOf, type FindingLike, type SessionLike } from "../src/export.ts";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) pass++; else { fail++; console.log("FAIL:", name); } };

const session: SessionLike = {
  id: "sess_abc",
  title: "Example engagement",
  goal_text: "Find auth bugs",
  scope_json: JSON.stringify([{ kind: "domain", value: "app.example.test" }, { kind: "domain", value: "api.example.test" }]),
  steps: 42,
  cost_usd: 1.2345,
  created_at: 1_700_000_000_000,
  ended_at: 1_700_000_900_000,
};
const findings: FindingLike[] = [
  { id: "f1", severity: "high", detail: "IDOR on orders\nAny user can read another user's order", impact: "PII disclosure",
    reproduce: "GET /api/orders/1002 as user A", command: "curl https://api.example.test/api/orders/1002", output: "200 OK {\"owner\":\"B\"}" },
  { id: "f2", severity: "info", detail: "Server header leaks version", impact: "", reproduce: "", command: "", output: "" },
  { id: "f3", severity: "critical", detail: "SQL injection in search", command: "curl 'https://app.example.test/search?q=1%27'" },
];

// ---- helpers ----
ok("title takes the first non-empty line", title(findings[0]!) === "IDOR on orders");
ok("slug is url-safe", slug("IDOR on orders!") === "idor-on-orders");
ok("locationOf pulls the first URL from evidence", locationOf(findings[0]!) === "https://api.example.test/api/orders/1002");
ok("locationOf is '' when no url", locationOf(findings[1]!) === "");

// ---- SARIF ----
const sarif = toSarif(session, findings, "9.9.9") as any;
ok("sarif version is 2.1.0", sarif.version === "2.1.0");
ok("one run", Array.isArray(sarif.runs) && sarif.runs.length === 1);
const run = sarif.runs[0];
ok("driver is operator with the given version", run.tool.driver.name === "operator" && run.tool.driver.version === "9.9.9");
ok("a result per finding", run.results.length === 3);
ok("critical+high map to error level", run.results.filter((r: any) => r.level === "error").length === 2);
ok("info maps to note level", run.results.some((r: any) => r.properties.severity === "info" && r.level === "note"));
ok("result carries the finding id as a fingerprint", run.results[0].partialFingerprints.operatorFindingId === "f1");
ok("result location uri is the evidence URL", run.results[0].locations[0].physicalLocation.artifactLocation.uri === "https://api.example.test/api/orders/1002");
ok("info finding with no URL falls back to a non-empty location", !!run.results.find((r: any) => r.properties.severity === "info").locations[0].physicalLocation.artifactLocation.uri);
ok("rules are referenced by results", run.results.every((r: any) => run.tool.driver.rules.some((rule: any) => rule.id === r.ruleId)));
ok("rules carry GitHub security-severity", run.tool.driver.rules.every((rule: any) => !!rule.properties["security-severity"]));
ok("sarif round-trips through JSON", (() => { try { JSON.parse(JSON.stringify(sarif)); return true; } catch { return false; } })());

// ---- Markdown report ----
const md = toReport(session, findings, "9.9.9");
ok("report has a title with the session name", md.includes("# Penetration test report — Example engagement"));
ok("report shows the goal", md.includes("**Goal:** Find auth bugs"));
ok("report lists the scope", md.includes("app.example.test") && md.includes("api.example.test"));
ok("report has a severity summary table", md.includes("| Severity | Count |") && md.includes("| **Total (unique)** | **3** |"));
ok("report orders critical before high before info", (() => {
  const c = md.indexOf("[CRITICAL]"), h = md.indexOf("[HIGH]"), i = md.indexOf("[INFO]");
  return c > -1 && h > -1 && i > -1 && c < h && h < i;
})());
ok("report includes impact + reproduce for the IDOR", md.includes("**Impact:** PII disclosure") && md.includes("**Reproduce:** GET /api/orders/1002 as user A"));
ok("report fences the command and output", md.includes("curl https://api.example.test/api/orders/1002"));
ok("report notes the operator version", md.includes("operator v9.9.9"));

// ---- verification + dedup ----
const vfindings: FindingLike[] = [
  { id: "v1", severity: "high", detail: "SQLi in search", verify_json: JSON.stringify({ status: "verified", detail: "marker present", oracle: "oracle" }) },
  { id: "v2", severity: "high", detail: "XSS on profile", verify_json: JSON.stringify({ status: "refuted", detail: "marker MISSING" }) },
  { id: "v3", severity: "low", detail: "open redirect", verify_json: null },
  { id: "v4", severity: "low", detail: "duplicate of v3", dup_of: "v3" },
];
const vmd = toReport(session, vfindings, "9.9.9");
ok("report excludes duplicates from the total", vmd.includes("| **Total (unique)** | **3** |"));
ok("report shows a verification line", vmd.includes("**Verification:**") && vmd.includes("1 verified") && vmd.includes("1 not verified") && vmd.includes("1 unverified"));
ok("report shows precision from verified÷checked", vmd.includes("precision 50%"));
ok("report notes merged duplicates", vmd.includes("1 duplicate merged"));
ok("verified finding carries a badge", vmd.includes("✓ verified"));
const vsarif = toSarif(session, vfindings, "9.9.9") as any;
ok("sarif drops duplicate findings", vsarif.runs[0].results.length === 3);
ok("sarif carries the verification status as a property", vsarif.runs[0].results.some((r: any) => r.properties.verification === "verified"));

// ---- empty session ----
const emptyMd = toReport({ id: "s0", title: "Nothing found", scope_json: "[]" }, [], "9.9.9");
ok("empty report says no findings", emptyMd.includes("No findings were recorded"));
const emptySarif = toSarif({ id: "s0" }, [], "9.9.9") as any;
ok("empty sarif has zero results and zero rules", emptySarif.runs[0].results.length === 0 && emptySarif.runs[0].tool.driver.rules.length === 0);

console.log(`${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
