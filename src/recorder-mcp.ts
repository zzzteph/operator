/**
 * recorder-mcp — a stdio MCP server the opencode session connects to. These are
 * the ONLY tools the operator injects; everything else (scanners, scripts) the
 * agent runs itself. The agent calls these to externalize its own thinking, and
 * every call lands in the shared store so the UI's hypothesis board updates live.
 *
 * Launched per session by the orchestrator via opencode config:
 *   mcp.servers.operator = { type:"local", command:["bun","run",".../recorder-mcp.ts"],
 *                            environment:{ OPERATOR_SESSION, OPERATOR_DB } }
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import * as store from "./store.ts";
import { SCOPE_RULES, inScope, scopeKindLabel, type ScopeEntry } from "./scope.ts";
import { fmtBytes, sendHttp } from "./http-evidence.ts";
import { join } from "node:path";
import { mkdirSync } from "node:fs";
import {
  RECON_CLASSES, APP_CLASSES, RECON_KEYS, APP_KEYS, RECON_TARGET,
  derivePhase, isDiscoveryClass, discoveryEvidenceOk, routeDiscoveryEvidenceOk, misconfigEvidenceOk, type Phase,
} from "./plan.ts";
import { formatFrontier } from "./frontier.ts";
import { looksLikeTakeover } from "./takeover.ts";
import { extractTitle, fingerprintTech, sweepHit } from "./sweep.ts";
import { ingest, crawlToMap } from "./spec.ts";
import { planExplore, appFingerprint, baselineOf, depthFor, exploreOutcome } from "./explore.ts";
import { judge, replayable, stripAuthHeaders, type VerifySpec } from "./findcheck.ts";
import { KNOWN_PATHS } from "./wordlist.ts";

// How an app's login posture reads on the board (informational only).
const AUTH_LABEL: Record<string, string> = {
  unknown: "auth?", unauthenticated: "no-auth", credentialed: "logged-in", auth_wall: "AUTH-WALLED",
};

const SESSION = process.env.OPERATOR_SESSION;
if (!SESSION) { console.error("recorder-mcp: OPERATOR_SESSION not set"); process.exit(1); }
store.open();

const ok = (text: string) => ({ content: [{ type: "text" as const, text }] });
const refuse = (text: string) => ({ content: [{ type: "text" as const, text }], isError: true });
const scopeNow = () => JSON.parse(store.getSession(SESSION!)?.scope_json || "[]") as ScopeEntry[];

// What counts as a raw HTTP message when the agent pastes one instead of using http_request.
const RAW_REQ = /^[A-Z]+ \S+ HTTP\/\d(\.\d)?\r?\n[\w-]+: /;
const RAW_RES = /^HTTP\/\d(\.\d)? \d{3}/;
const NEEDS_EVIDENCE =
  "A finding needs evidence someone else can check. Send the request that shows the issue through " +
  "operator_http_request and pass the returned id in exchange_ids (best: operator keeps the exact request and " +
  "response). If it isn't HTTP (an open service, a leaked file), give the exact command you ran in `command` " +
  "and its verbatim output in `output`. A description of a request or a summary of a response is not evidence.";

/** Replay a finding's proving exchange and judge it against the oracle; store the verdict. Returns a human line.
 *  Shared by finding_record (inline, at record time) and verify_finding (an already-recorded finding). */
async function runVerify(id: string, citedIds: string[], spec: VerifySpec, nonHttp: boolean): Promise<string> {
  try {
    const exId = (spec.exchangeId && citedIds.includes(spec.exchangeId)) ? spec.exchangeId : citedIds[0];
    const ex = exId ? store.getExchanges(SESSION!, [exId])[0] : undefined;
    if (!ex) {
      store.setFindingVerify(id, judge({ method: "", originalStatus: null, spec, replay: null, reason: nonHttp ? "non-HTTP evidence — not replayable" : "no cited exchange to replay" }));
      return "";
    }
    const m = String(ex.method || "GET").toUpperCase();
    const can = replayable(m, spec);
    if (!inScope(ex.url, scopeNow())) {
      store.setFindingVerify(id, judge({ method: m, originalStatus: ex.status, spec, replay: null, reason: "proving request is now out of scope" }));
      return " (unverified — out of scope)";
    }
    if (!can.ok) {
      store.setFindingVerify(id, judge({ method: m, originalStatus: ex.status, spec, replay: null, reason: can.reason }));
      return ` (unverified — ${can.reason})`;
    }
    let rawReq = RAW_REQ.test(ex.request || "") ? ex.request : undefined;
    if (spec.stripAuth && rawReq) rawReq = stripAuthHeaders(rawReq);
    const replay = await sendHttp({ url: ex.url, method: m, raw: rawReq, timeoutMs: 15000 });
    const v = judge({ method: m, originalStatus: ex.status, spec, replay: { status: replay.status, body: replay.response } });
    store.setFindingVerify(id, v);
    store.logEvent(SESSION!, "finding.verify", { id, status: v.status, oracle: v.oracle, replayed: replay.status ?? null }, "verify_finding");
    return v.status === "verified" ? ` VERIFIED — ${v.detail}.`
      : v.status === "refuted" ? ` NOT VERIFIED — ${v.detail}. Recheck before relying on it.`
      : ` unverified — ${v.detail}.`;
  } catch (e: any) {
    try { store.setFindingVerify(id, judge({ method: "", originalStatus: null, spec, replay: null, reason: `replay error: ${String(e?.message ?? e).slice(0, 120)}` })); } catch { /* ignore */ }
    return " (verify failed to run)";
  }
}

const server = new McpServer({ name: "operator-recorder", version: "0.1.0" });

server.registerTool("hypothesis_create", {
  title: "Record a hypothesis",
  description: "Record a new attack hypothesis (an idea you intend to test). Returns its id. " +
    "Create one BEFORE you start testing an idea, so your work is tracked. confidence is 0-100.",
  inputSchema: { title: z.string(), rationale: z.string().optional(), confidence: z.number().min(0).max(100).optional() },
}, async ({ title, rationale, confidence }) => {
  const id = store.createHypothesis(SESSION!, title, rationale ?? "", confidence);
  store.logEvent(SESSION!, "hypothesis.create", { id, title }, "hypothesis_create");
  return ok(id);
});

server.registerTool("hypothesis_update", {
  title: "Update a hypothesis",
  description: "Move a hypothesis along: status proposed→testing→confirmed/refuted/abandoned, " +
    "update confidence (0-100), and/or append a line of evidence. Call this as you learn more.",
  inputSchema: {
    id: z.string(),
    status: z.enum(["proposed", "testing", "confirmed", "refuted", "abandoned"]).optional(),
    evidence: z.string().optional(),
    confidence: z.number().min(0).max(100).optional(),
  },
}, async ({ id, status, evidence, confidence }) => {
  store.updateHypothesis(id, status, evidence, confidence);
  store.logEvent(SESSION!, "hypothesis.update", { id, status }, "hypothesis_update");
  return ok(`updated ${id}`);
});

server.registerTool("http_request", {
  title: "Send an HTTP request and keep it as evidence",
  description: "Send one HTTP request from operator itself and keep the exact request and response. Returns an " +
    "exchange id to cite in operator_finding_record, plus the response. In-scope URLs only. Redirects are not " +
    "followed; certificates are not checked. Give method/url/headers/body, or `raw` for a request you wrote " +
    "byte for byte (odd paths, duplicate headers, smuggling) — it is sent as is to the url's host and port.",
  inputSchema: {
    url: z.string().describe("Full URL, e.g. https://app.example.com/api/orders?id=2"),
    method: z.string().optional().describe("Default GET"),
    headers: z.record(z.string(), z.string()).optional(),
    body: z.string().optional(),
    raw: z.string().optional().describe("A complete request: request line, headers, blank line, body"),
    timeout_s: z.number().min(1).max(120).optional(),
  },
}, async ({ url, method, headers, body, raw, timeout_s }) => {
  if (!inScope(url, scopeNow())) return refuse(`${url} is out of scope; nothing was sent. Check operator_scope_get.`);
  try {
    const x = await sendHttp({ url, method, headers, body, raw, timeoutMs: (timeout_s ?? 20) * 1000 });
    const id = store.recordExchange({ sessionId: SESSION!, ...x });
    store.logEvent(SESSION!, "http.exchange", { id, method: x.method, url: x.url, status: x.status, ms: x.durationMs }, "http_request");
    const cut = 6000;
    const shown = x.response.length > cut ? x.response.slice(0, cut) + `\n[… ${fmtBytes(x.response.length - cut)} more kept with the exchange]` : x.response;
    return ok(`exchange ${id} · ${x.status ?? "no status"} · ${x.durationMs} ms${x.notes.length ? " · " + x.notes.join("; ") : ""}\n\n${shown}`);
  } catch (e: any) {
    return refuse(`request failed: ${e?.message ?? e}`);
  }
});

server.registerTool("finding_record", {
  title: "Record a confirmed finding",
  description: "Record a vulnerability you have confirmed, with evidence someone else can check. Cite the " +
    "operator_http_request exchanges that show it (exchange_ids), say what an attacker gets (impact), and give " +
    "numbered steps to reproduce. For non-HTTP issues give the exact command and its verbatim output instead. " +
    "Findings without such evidence are refused. Link it to the hypothesis it confirms. " +
    "ALWAYS pass `verify` with an oracle: operator replays the proving request and only a finding whose oracle " +
    "holds on that fresh request counts as VERIFIED — that is the number people trust, so give a marker (verify.expect) " +
    "that proves the bug (an SSTI result like 49, a leaked secret or file content, a value from another user's record).",
  inputSchema: {
    severity: z.enum(["info", "low", "medium", "high", "critical"]),
    detail: z.string().describe("What is wrong, where: the endpoint, parameter and the flaw"),
    hypothesis_id: z.string().optional(),
    exchange_ids: z.array(z.string()).optional().describe("Ids from operator_http_request that show the issue, in order"),
    impact: z.string().optional().describe("What an attacker can do with it, concretely"),
    reproduce: z.string().optional().describe("Numbered steps another tester can follow"),
    command: z.string().optional().describe("Non-HTTP evidence: the exact command you ran"),
    output: z.string().optional().describe("Non-HTTP evidence: its verbatim output"),
    request: z.string().optional().describe("Only if you could not use operator_http_request: the raw HTTP request as sent"),
    response: z.string().optional().describe("…and the raw HTTP response as received, status line first"),
    verify: z.object({
      exchange_id: z.string().optional().describe("Which cited exchange proves it (default: the first)"),
      expect: z.string().optional().describe("A string that MUST appear in the replay response — the marker that proves the bug"),
      absent: z.string().optional().describe("A string that must NOT appear (e.g. a login prompt, for an auth bypass)"),
      status: z.number().optional().describe("The exact status the replay must return"),
      strip_auth: z.boolean().optional().describe("Replay with Authorization/Cookie/API-key headers removed, to prove it works unauthenticated"),
    }).optional().describe("The oracle operator replays to verify the finding. Strongly recommended on every finding."),
  },
}, async ({ severity, detail, hypothesis_id, exchange_ids, impact, reproduce, command, output, request, response, verify }) => {
  const ids = [...new Set(exchange_ids ?? [])];
  if (ids.length) {
    const found = new Set(store.getExchanges(SESSION!, ids).map((x) => x.id));
    const missing = ids.filter((i) => !found.has(i));
    if (missing.length) return refuse(`unknown exchange id(s): ${missing.join(", ")}. Use ids returned by operator_http_request in this session.`);
  }
  const rawHttp = !!request && !!response && RAW_REQ.test(request) && RAW_RES.test(response);
  const cmdOut = !!command?.trim() && !!output?.trim();
  if (!ids.length && !rawHttp && !cmdOut) {
    const why = request || response ? " The request/response given are not raw HTTP messages (a request line like `GET /path HTTP/1.1` with headers; a response starting `HTTP/1.1 200`)." : "";
    return refuse(NEEDS_EVIDENCE + why);
  }
  const id = store.recordFinding({ sessionId: SESSION!, hypothesisId: hypothesis_id, severity, detail,
    exchangeIds: ids, impact, reproduce, command, output,
    request: rawHttp ? request : undefined, response: rawHttp ? response : undefined });
  store.logEvent(SESSION!, "finding.record", { id, severity, exchanges: ids.length }, "finding_record");
  // Verification: replay the proving request and judge it against the oracle the agent gave. A finding is
  // VERIFIED only when a strong oracle actually held on the fresh request; a bare status echo is "unverified",
  // so the precision number never counts a guess. Non-HTTP (command) findings stay unverified.
  const spec: VerifySpec = { exchangeId: verify?.exchange_id, expect: verify?.expect, absent: verify?.absent, status: verify?.status, stripAuth: verify?.strip_auth };
  const verifyMsg = await runVerify(id, ids, spec, cmdOut && !ids.length);
  const hint = !verify && ids.length ? " Tip: pass `verify` with a marker (verify.expect) so this counts as VERIFIED." : "";
  return ok(id + verifyMsg + hint);
});

server.registerTool("chain_record", {
  title: "Record an attack chain",
  description: "Record a chain that links several hypotheses/findings into a higher-impact path.",
  inputSchema: {
    hypothesis_ids: z.array(z.string()),
    steps: z.array(z.string()),
    impact: z.string(),
  },
}, async ({ hypothesis_ids, steps, impact }) => {
  const id = store.recordChain({ sessionId: SESSION!, hypothesisIds: hypothesis_ids, steps, impact });
  store.logEvent(SESSION!, "chain.record", { id }, "chain_record");
  return ok(id);
});

server.registerTool("verify_finding", {
  title: "Verify a finding you already recorded",
  description: "Replay a recorded finding's proving request and check an oracle so it counts as VERIFIED — the " +
    "number people trust. Give the finding id and a marker (expect) that proves the bug, or absent/status. Use " +
    "strip_auth to prove it works with no credentials. Verify every finding; unverified ones don't count toward precision.",
  inputSchema: {
    finding_id: z.string(),
    expect: z.string().optional().describe("A string that MUST appear in the replay response — the marker that proves the bug"),
    absent: z.string().optional().describe("A string that must NOT appear (e.g. a login prompt)"),
    status: z.number().optional().describe("The exact status the replay must return"),
    exchange_id: z.string().optional().describe("Which cited exchange to replay (default: the first)"),
    strip_auth: z.boolean().optional().describe("Replay with Authorization/Cookie/API-key headers removed"),
  },
}, async ({ finding_id, expect, absent, status, exchange_id, strip_auth }) => {
  const f = store.getFindingRow(finding_id);
  if (!f || f.session_id !== SESSION) return refuse(`unknown finding ${finding_id} in this session.`);
  let cited: string[] = []; try { cited = JSON.parse(f.exchange_ids_json || "[]"); } catch { /* none */ }
  if (!cited.length) return refuse(`finding ${finding_id} cites no operator_http_request exchange to replay. Re-record it citing the proving exchange, or it stays unverified.`);
  const msg = await runVerify(finding_id, cited, { exchangeId: exchange_id, expect, absent, status, stripAuth: strip_auth }, false);
  return ok(`${finding_id}${msg || " — verdict recorded"}`);
});

server.registerTool("screenshot_attach", {
  title: "Attach a screenshot",
  description: "Attach a screenshot file (absolute path) as evidence, optionally to a hypothesis.",
  inputSchema: {
    path: z.string(),
    hypothesis_id: z.string().optional(),
    caption: z.string().optional(),
  },
}, async ({ path, hypothesis_id, caption }) => {
  const id = store.attachScreenshot({ sessionId: SESSION!, hypothesisId: hypothesis_id, path, caption });
  store.logEvent(SESSION!, "screenshot.attach", { id, path }, "screenshot_attach");
  return ok(id);
});

server.registerTool("asset_record", {
  title: "Record discovered assets",
  description: "Record discovered assets (endpoints, hosts, urls, parameters) in one batch. Deduped. " +
    "Use kind='endpoint'|'host'|'url'|'param'. Safe to call with many at once.",
  inputSchema: {
    assets: z.array(z.object({
      kind: z.enum(["endpoint", "host", "url", "param"]),
      value: z.string(),
      meta: z.record(z.string(), z.any()).optional(),
    })),
  },
}, async ({ assets }) => {
  const n = store.recordAssets(SESSION!, assets);
  store.logEvent(SESSION!, "asset.record", { count: n }, "asset_record");
  return ok(`recorded ${n} assets`);
});

server.registerTool("probe_paths", {
  title: "Probe known unlinked paths",
  description: "Content discovery: try a built-in list of high-signal unlinked paths (admin areas, API " +
    "specs/docs, source-control and backup artifacts, config/secret files, common endpoints) against an " +
    "in-scope base URL and record what exists. Use it early on every target and again on any new host — it " +
    "finds surface that is not linked from pages or declared in a spec. Returns the hits (status < 400, plus " +
    "401/403 which mean 'exists but protected'). Pass `extra` to add your own guesses.",
  inputSchema: {
    base_url: z.string().describe("The target root, e.g. http://127.0.0.1:8000"),
    extra: z.array(z.string()).optional().describe("Extra root-relative paths to try alongside the built-in list"),
    max: z.number().min(1).max(400).optional().describe("Cap on requests (default: the whole list)"),
  },
}, async ({ base_url, extra, max }) => {
  const root = base_url.replace(/\/+$/, "");
  if (!inScope(root + "/", scopeNow())) return refuse(`${base_url} is out of scope. Check operator_scope_get.`);
  const paths = [...new Set([...KNOWN_PATHS, ...(extra ?? [])])].slice(0, max ?? 999);
  const hits: { path: string; status: number; bytes: number; note: string }[] = [];
  let sent = 0;
  for (const p of paths) {
    const url = root + (p.startsWith("/") ? p : "/" + p);
    if (!inScope(url, scopeNow())) continue;
    try {
      const x = await sendHttp({ url, method: "GET", timeoutMs: 8000 });
      sent++;
      const s = x.status ?? 0;
      if (s && s < 400) hits.push({ path: p, status: s, bytes: x.bytes, note: s >= 300 ? "redirect" : "ok" });
      else if (s === 401 || s === 403) hits.push({ path: p, status: s, bytes: x.bytes, note: "exists but protected" });
    } catch { /* host down / timeout — skip this path */ }
  }
  if (hits.length) store.recordAssets(SESSION!, hits.map((h) => ({ kind: "url", value: root + h.path, meta: { status: h.status, via: "probe_paths" } })));
  store.logEvent(SESSION!, "probe.paths", { base: root, sent, hits: hits.length }, "probe_paths");
  if (!hits.length) return ok(`probed ${sent} paths on ${root}; nothing unlinked turned up (all 404/empty).`);
  hits.sort((a, b) => a.status - b.status || a.path.localeCompare(b.path));
  const lines = hits.map((h) => `  ${String(h.status).padStart(3)}  ${h.path}  (${fmtBytes(h.bytes)})${h.note === "ok" ? "" : " — " + h.note}`).join("\n");
  return ok(`probed ${sent} paths on ${root}, ${hits.length} exist:\n${lines}\n\nPull any API spec with operator_ingest_spec, open admin/debug pages, and test each hit as a lead.`);
});

server.registerTool("check_takeover", {
  title: "Check hosts for subdomain takeover / dangling DNS",
  description: "Fetch each in-scope host and check its response against a built-in list of cloud-provider " +
    "'unclaimed resource' fingerprints (S3, GitHub Pages, Heroku, Fastly, Azure, Netlify, Vercel, Shopify, " +
    "Zendesk, and more). A match means the host still points at a service whose resource is gone — a likely " +
    "subdomain takeover. Run it across the hosts recon turned up, especially resolved-but-not-live and dangling " +
    "CNAME candidates — that is where subdomain findings hide. A hit is a lead to confirm (is the resource " +
    "claimable?) and then record with operator_finding_record, not an automatic finding.",
  inputSchema: {
    hosts: z.array(z.string()).min(1).max(100).describe("Hosts or URLs to check, e.g. [\"dev.example.com\", \"https://old.example.com\"]"),
  },
}, async ({ hosts }) => {
  const results: { host: string; status: number; service?: string; takeover: boolean; note: string }[] = [];
  let checked = 0;
  for (const h of hosts) {
    const url = /^https?:\/\//i.test(h) ? h : `https://${h.replace(/\/+$/, "")}/`;
    if (!inScope(url, scopeNow())) { results.push({ host: h, status: 0, takeover: false, note: "out of scope — skipped" }); continue; }
    try {
      const x = await sendHttp({ url, method: "GET", timeoutMs: 8000 });
      checked++;
      const v = looksLikeTakeover(x.status, x.response ?? "");
      results.push({ host: h, status: x.status ?? 0, service: v.service, takeover: v.takeover, note: v.reason });
    } catch { results.push({ host: h, status: 0, takeover: false, note: "no answer / timeout" }); }
  }
  const hits = results.filter((r) => r.takeover);
  // Record every checked host as an asset (so the check surfaces the hosts too); flag the hits.
  const assets = results.filter((r) => r.status || r.takeover).map((r) => ({
    kind: "host", value: r.host.replace(/^https?:\/\//i, "").replace(/\/.*$/, ""),
    meta: { via: "check_takeover", status: r.status, takeover: r.takeover, service: r.service },
  }));
  if (assets.length) store.recordAssets(SESSION!, assets);
  store.logEvent(SESSION!, "recon.takeover", { checked, hits: hits.length, services: [...new Set(hits.map((h) => h.service))] }, "check_takeover");
  if (!hits.length) return ok(`checked ${checked} host(s) for takeover; no unclaimed-service fingerprints matched. (Resolved-but-not-live hosts and dangling CNAMEs are still worth a manual look.)`);
  const lines = hits.map((h) => `  ${h.host} → ${h.service} (${h.status || "no status"}) — ${h.note}`).join("\n");
  return ok(`checked ${checked} host(s); ${hits.length} likely subdomain takeover(s):\n${lines}\n\nConfirm each is claimable (can you register the resource the host points at?), then record it with operator_finding_record.`);
});

server.registerTool("sweep", {
  title: "Sweep a cluster of hosts with one check",
  description: "Breadth over a cluster: run ONE check across EVERY host you pass, cheaply, and record per-host " +
    "results. For each in-scope host operator sends the request and records whether it is live (with its status, " +
    "page title and a tech fingerprint), attaches the live hosts to the target as members, and flags the hosts that " +
    "match the check. This is how you turn \"46 WordPress hosts\" into 46 real outcomes instead of testing one and " +
    "asserting the rest — the live breadth a mass scope is about. Run it with check \"probe\" first to triage a cluster " +
    "(live/title/tech), then \"path\" or \"contains\" for a stack-wide check (e.g. /server-status, /wp-json/wp/v2/users, " +
    "a Drupal CHANGELOG string). Then deep-dive the interesting hits with operator_http_request / operator_browser_map " +
    "and record findings. It records a light exchange per live host, so the plan's per-host coverage reflects what you " +
    "actually touched.",
  inputSchema: {
    target: z.string().describe("Target id (operator_target_add) these hosts belong to — live ones are attached to it"),
    hosts: z.array(z.string()).min(1).max(400).describe("Hosts/urls to sweep, e.g. a cluster's members"),
    check: z.enum(["probe", "path", "contains"]).optional()
      .describe("probe (default): GET / and triage. path: GET `path` on each host, hit = 2xx/401/403. contains: GET `path`, hit = response contains `marker`."),
    path: z.string().optional().describe("Root-relative path for check=path/contains, e.g. /wp-json/wp/v2/users"),
    marker: z.string().optional().describe("For check=contains: substring that marks a hit, e.g. '\"slug\":'"),
    scheme: z.enum(["https", "http", "both"]).optional().describe("Default https; both tries https then http."),
  },
}, async ({ target, hosts, check, path, marker, scheme }) => {
  const t = store.getTarget(SESSION!, target);
  if (!t) return refuse(`unknown target "${target}". Register it with operator_target_add first. See operator_plan_get.`);
  const chk = check ?? "probe";
  if (chk === "contains" && !marker) return refuse(`check "contains" needs a marker (the substring that means a hit).`);
  const rel = chk === "probe" ? "/" : (path ? (path.startsWith("/") ? path : "/" + path) : "/");
  const schemes = scheme === "http" ? ["http"] : scheme === "both" ? ["https", "http"] : ["https"];
  const live: string[] = [];
  const hits: { host: string; status: number; title: string }[] = [];
  let checked = 0, liveN = 0, oos = 0;
  const seen = new Set<string>();
  for (const raw of hosts) {
    const hk = raw.replace(/^https?:\/\//i, "").replace(/\/.*$/, "").replace(/:\d+$/, "").trim().toLowerCase();
    if (!hk || seen.has(hk)) continue;
    seen.add(hk);
    let got: Awaited<ReturnType<typeof sendHttp>> | null = null;
    let anyInScope = false;
    for (const s of schemes) {
      const url = /^https?:\/\//i.test(raw) ? raw : `${s}://${hk}${rel}`;
      if (!inScope(url, scopeNow())) continue;
      anyInScope = true;
      try { got = await sendHttp({ url, method: "GET", timeoutMs: 8000 }); break; } catch { /* try next scheme */ }
    }
    if (!anyInScope) { oos++; continue; }
    checked++;
    if (got && got.status) {
      liveN++; live.push(hk);
      const title = extractTitle(got.response);
      const tech = fingerprintTech(got.response);
      const hit = sweepHit(chk, got.status, got.response, marker);
      // A light exchange per live host: real evidence, and the per-host "touched" signal the gate reads.
      store.recordExchange({ sessionId: SESSION!, ...got, response: got.response.slice(0, 4000) });
      // Merge, so the triage lands on a host enumeration already recorded (else it would be dropped).
      store.recordAssetsMerge(SESSION!, [{ kind: "host", value: hk, meta: { via: "sweep", live: true, status: got.status, title, tech, hit } }]);
      if (hit) hits.push({ host: hk, status: got.status, title });
    } else {
      store.recordAssetsMerge(SESSION!, [{ kind: "host", value: hk, meta: { via: "sweep", live: false } }]);
    }
  }
  if (live.length) store.setTargetHosts(SESSION!, target, live, "add");
  store.logEvent(SESSION!, "recon.sweep", { target, checked, live: liveN, hits: hits.length, check: chk, path: chk === "probe" ? undefined : rel }, "sweep");
  const oosNote = oos ? ` (${oos} out of scope, skipped)` : "";
  if (chk === "probe")
    return ok(`swept ${checked} host(s)${oosNote}: ${liveN} live, attached to "${t.name}". Per-host status/title/tech are recorded as assets. ` +
      `Now run targeted sweeps (check "path"/"contains") for this stack's known endpoints, and deep-dive the ones worth a closer look.`);
  if (!hits.length)
    return ok(`swept ${checked} host(s)${oosNote} for ${rel}: ${liveN} live, 0 matched. Live hosts are attached to "${t.name}".`);
  const lines = hits.slice(0, 40).map((h) => `  ${String(h.status).padStart(3)}  ${h.host}${h.title ? `  — ${h.title}` : ""}`).join("\n");
  return ok(`swept ${checked} host(s)${oosNote} for ${rel}: ${liveN} live, ${hits.length} matched:\n${lines}${hits.length > 40 ? `\n  … +${hits.length - 40} more` : ""}\n\n` +
    `Each match is a lead — confirm the impact on a few, then operator_finding_record (cite the host). A bug that replays across the cluster is one finding noting all affected hosts.`);
});

server.registerTool("battery", {
  title: "Run one risk-class check across every host in a cluster",
  description: "Per-host DEPTH — the step that makes a range-host as deeply tested as a solo one. Take a check you " +
    "derived on a representative (a known-CVE path, an exposed file, a content-discovery route, an injection payload " +
    "and the tell that proves it fired) and EXECUTE it against EVERY host in the cluster, tagged with its risk class. " +
    "The host is the unit of depth: a cluster of 46 WordPress sites is not covered by deep-testing one and asserting " +
    "the rest — the unpatched version, the dev host with debug on, the one extra exposed file live on the host you " +
    "skipped. operator_battery records a per-host coverage cell for (host, class) so the host_depth gate can see each " +
    "host was actually checked, flags any host that answers structurally differently (deep-dive those individually), " +
    "and reports the hits as leads. Run the mechanical classes across the whole cluster this way: route_discovery, " +
    "injection, misconfig, known_cve. Keep the deep classes (authn_authz, access_control, ssrf, business_logic) on a " +
    "representative plus any flagged host — identical hosts inherit. Map/confirm a representative first, so the check " +
    "you spray is a real one. A bug that replays across the cluster is ONE finding that names all affected hosts.",
  inputSchema: {
    target: z.string().describe("Target id (operator_target_add) the hosts belong to — live ones are attached to it"),
    class: z.string().describe(`Risk class this check covers. Mechanical (run cluster-wide): route_discovery | injection | misconfig | known_cve. Any app class is accepted: ${APP_KEYS.join(" | ")}`),
    hosts: z.array(z.string()).min(1).max(400).describe("The cluster's hosts to execute the check against"),
    check: z.enum(["path", "contains", "inject"]).describe("path: GET `path`, hit = 2xx/401/403. contains: GET `path`, hit = `marker` in body. inject: GET `path` with `param`=`payload`, hit = `marker` in body."),
    path: z.string().describe("Root-relative path, e.g. /wp-content/debug.log, /CHANGELOG.txt, or /search"),
    marker: z.string().optional().describe("For contains/inject: substring that proves the check matched — a CVE banner, a SQL error string, a reflected canary, an SSTI result like 49"),
    param: z.string().optional().describe("For inject: the query parameter that carries the payload, e.g. q"),
    payload: z.string().optional().describe("For inject: the payload value, e.g. ' OR '1'='1  or a {{7*7}} canary"),
    scheme: z.enum(["https", "http", "both"]).optional().describe("Default https; both tries https then http."),
  },
}, async ({ target, class: cls, hosts, check, path, marker, param, payload, scheme }) => {
  const t = store.getTarget(SESSION!, target);
  if (!t) return refuse(`unknown target "${target}". Register it with operator_target_add first. See operator_plan_get.`);
  if (!APP_KEYS.includes(cls)) return refuse(`"${cls}" is not an app class. Use one of: ${APP_KEYS.join(", ")}.`);
  if ((check === "contains" || check === "inject") && !marker) return refuse(`check "${check}" needs a marker (the substring that proves the check fired).`);
  if (check === "inject" && (!param || !payload)) return refuse(`check "inject" needs a param and a payload (the value to put in it).`);
  const rel = path.startsWith("/") ? path : "/" + path;
  const schemes = scheme === "http" ? ["http"] : scheme === "both" ? ["https", "http"] : ["https"];
  const live: string[] = [];
  const hits: { host: string; status: number; title: string }[] = [];
  const results: { host: string; status: number; hit: boolean; live: boolean }[] = [];
  let checked = 0, liveN = 0, oos = 0;
  const seen = new Set<string>();
  for (const raw of hosts) {
    const hk = raw.replace(/^https?:\/\//i, "").replace(/\/.*$/, "").replace(/:\d+$/, "").trim().toLowerCase();
    if (!hk || seen.has(hk)) continue;
    seen.add(hk);
    let got: Awaited<ReturnType<typeof sendHttp>> | null = null;
    let anyInScope = false;
    for (const s of schemes) {
      const base = `${s}://${hk}`;
      let url = `${base}${rel}`;
      if (check === "inject") { const sep = rel.includes("?") ? "&" : "?"; url = `${base}${rel}${sep}${encodeURIComponent(param!)}=${encodeURIComponent(payload!)}`; }
      if (!inScope(url, scopeNow())) continue;
      anyInScope = true;
      try { got = await sendHttp({ url, method: "GET", timeoutMs: 8000 }); break; } catch { /* try next scheme */ }
    }
    if (!anyInScope) { oos++; continue; }
    checked++;
    if (got && got.status) {
      liveN++; live.push(hk);
      const title = extractTitle(got.response);
      const tech = fingerprintTech(got.response);
      const hit = check === "path" ? sweepHit("path", got.status, got.response, undefined) : (got.response || "").includes(marker!);
      store.recordExchange({ sessionId: SESSION!, ...got, response: got.response.slice(0, 4000) });
      store.recordAssetsMerge(SESSION!, [{ kind: "host", value: hk, meta: { via: "battery", class: cls, live: true, status: got.status, title, tech, hit } }]);
      results.push({ host: hk, status: got.status, hit, live: true });
      if (hit) hits.push({ host: hk, status: got.status, title });
    } else {
      store.recordAssetsMerge(SESSION!, [{ kind: "host", value: hk, meta: { via: "battery", class: cls, live: false } }]);
      results.push({ host: hk, status: 0, hit: false, live: false });
    }
  }
  // Anomaly = a live host whose status class deviates from the cluster's mode (one 500 among 200s, one
  // open 200 among 403s). That is the host that is NOT identical to its neighbours and earns a look.
  const liveResults = results.filter((r) => r.live);
  const bucket = (s: number) => Math.floor(s / 100);
  let modeBucket = -1;
  { const m = new Map<number, number>(); for (const r of liveResults) m.set(bucket(r.status), (m.get(bucket(r.status)) ?? 0) + 1); let bn = -1; for (const [k, v] of m) if (v > bn) { bn = v; modeBucket = k; } }
  let anomN = 0;
  const rows = results.map((r) => {
    const anomaly = r.live && liveResults.length >= 3 && bucket(r.status) !== modeBucket;
    if (anomaly) anomN++;
    const outcome = r.live && r.hit ? "found" : "clean";
    const ev = (!r.live ? "no response" : `${r.status}${r.hit ? ` hit:${(marker ?? "2xx/401/403").slice(0, 32)}` : ""}${anomaly ? " (anomalous status)" : ""}`).slice(0, 200);
    return { host: r.host, cls, outcome, evidence: ev, anomaly };
  });
  const recorded = store.recordHostChecks(SESSION!, target, rows);
  if (live.length) store.setTargetHosts(SESSION!, target, live, "add");
  store.logEvent(SESSION!, "recon.battery", { target, class: cls, checked, live: liveN, hits: hits.length, anomalies: anomN, check, path: rel }, "battery");
  const oosNote = oos ? ` (${oos} out of scope, skipped)` : "";
  const anomNote = anomN ? ` ${anomN} answered differently — deep-dive those individually.` : "";
  if (!hits.length)
    return ok(`battery [${cls}] executed on ${recorded} host(s)${oosNote} (${liveN} live) at ${rel}: 0 matched.${anomNote} ` +
      `Every host now has ${cls} recorded as checked. Run the other mechanical classes the same way; the host_depth gate clears once each is executed across the cluster.`);
  const lines = hits.slice(0, 40).map((h) => `  ${String(h.status).padStart(3)}  ${h.host}${h.title ? `  — ${h.title}` : ""}`).join("\n");
  return ok(`battery [${cls}] executed on ${recorded} host(s)${oosNote} (${liveN} live) at ${rel}: ${hits.length} matched:\n${lines}${hits.length > 40 ? `\n  … +${hits.length - 40} more` : ""}${anomNote}\n\n` +
    `Each match is a lead — confirm impact on a few and operator_finding_record (cite the hosts). A bug that replays across the cluster is ONE finding naming all affected hosts.`);
});

server.registerTool("target_hosts", {
  title: "Attach hosts to a target",
  description: "Add hosts to a target's structured membership — the host set the plan board and the report show, and " +
    "the depth/breadth gates measure exploration against. Use it to assign a cluster's hosts to their target when you " +
    "didn't pass them at creation, or to move late-discovered hosts onto the right target. operator_sweep attaches live " +
    "hosts automatically, so reach for this mainly to record membership you already know.",
  inputSchema: {
    target: z.string().describe("Target id from operator_target_add"),
    hosts: z.array(z.string()).min(1).max(5000).describe("Hosts/urls that belong to this target"),
    mode: z.enum(["add", "replace"]).optional().describe("add (default) extends the set; replace overwrites it"),
  },
}, async ({ target, hosts, mode }) => {
  const n = store.setTargetHosts(SESSION!, target, hosts, mode ?? "add");
  if (n < 0) return refuse(`unknown target "${target}". Register it with operator_target_add first. See operator_plan_get.`);
  store.logEvent(SESSION!, "target.hosts", { target, added: hosts.length, total: n }, "target_hosts");
  return ok(`"${store.getTarget(SESSION!, target)?.name ?? target}" now has ${n} host(s) attached. Sweep them with operator_sweep so each is actually probed, not just listed.`);
});

// The operator can edit scope while a run is going. The briefing only carries the
// scope at start, so the agent re-reads it here before touching a new host.
server.registerTool("scope_get", {
  title: "Read the current scope",
  description: "Return the current scope. The operator can change it while you work: call this before you touch " +
    "a host you have not touched yet, and treat what it returns as the rule.",
  inputSchema: {},
}, async () => {
  const scope = scopeNow();
  const lines = scope.map((e) => `- ${e.value} (${scopeKindLabel(e.kind)})`).join("\n");
  return ok(`${lines || "(empty — nothing is in scope; stop)"}\n\n${SCOPE_RULES}`);
});

server.registerTool("note_write", {
  title: "Write a note",
  description: "Jot a freeform note to your own working memory (reasoning, next steps, dead ends).",
  inputSchema: { text: z.string() },
}, async ({ text }) => {
  store.logEvent(SESSION!, "note", { text }, "note_write");
  return ok("noted");
});

// ---- the coverage ledger: external memory that keeps the run moving through its checklist ----
const PHASE_BLURB: Record<Phase, string> = {
  recon: "RECON — enumerate the surface and record each recon check, then register the live apps as targets.",
  testing: "TESTING — work the targets one at a time; cover every risk class on each before you finish.",
  correlation: "CORRELATION — every target is covered; now look across them for shared stacks/SSO/creds and chain.",
};
const clip = (s: string, n: number) => (s.length > n ? s.slice(0, n - 1) + "…" : s);
// The board is deliberately compact: markers, not evidence; covered targets collapse to one line;
// notes are clipped. The full ledger (evidence, exchanges) lives in SQLite and is never rendered
// here, so pulling the board stays cheap however large the scope grows.
function renderBoard(): string {
  const v = store.planView(SESSION!);
  const phase = derivePhase(v.state);
  const rc = RECON_CLASSES.map((c) => `  ${v.recon.covered.includes(c.key) ? "[x]" : "[ ]"} ${c.key}`).join("  ");
  const open = v.targets.filter((t) => t.pending.length > 0);
  const done = v.targets.filter((t) => t.pending.length === 0);
  let tgts: string;
  if (!v.targets.length) {
    tgts = "  (none registered yet — use operator_target_add)";
  } else {
    const glyph = (o?: string) => o === "found" ? "[!]" : o === "na" ? "[-]" : o === "blocked" ? "[~]" : o === "clean" ? "[x]" : "[ ]";
    const appLine = (t: typeof v.targets[number]) => {
      const feats = (t.features ?? []).length ? `\n    features: ${t.features.slice(0, 6).map((f: any) => f.name).join(", ")}${t.features.length > 6 ? `, +${t.features.length - 6}` : ""}` : "";
      const objs = (t.objects ?? []).length ? `\n    objects (test for IDOR/BOLA): ${t.objects.slice(0, 6).map((o: any) => o.type + (o.id ? `=${o.id}` : "")).join(", ")}` : "";
      return { feats, objs, auth: AUTH_LABEL[t.authState ?? "unknown"] ?? "auth?" };
    };
    const openLines = open.slice(0, 30).map((t) => {
      const cells = APP_CLASSES.map((c) => `${glyph(t.cells.find((x) => x.class === c.key)?.outcome)}${c.key}`).join(" ");
      const sk = store.matchedSkills(`${t.tech ?? ""} ${t.note ?? ""}`);
      const skLine = sk.length ? `\n    skills: ${sk.map((s) => s.id).join(", ")} — load with operator_skill and work before marking clean` : "";
      const a = appLine(t);
      return `  • ${t.name} (${t.id}) <${a.auth}>${t.tech ? ` — ${clip(t.tech, 50)}` : ""}  [${t.covered.length}/${APP_CLASSES.length}]\n    ${cells}${a.feats}${a.objs}${skLine}${t.note ? `\n    note: ${clip(t.note.replace(/\n/g, " / "), 180)}` : ""}`;
    });
    if (open.length > 30) openLines.push(`  …and ${open.length - 30} more targets with open checks`);
    const doneLines = done.slice(0, 40).map((t) =>
      `  ✓ ${t.name} (${t.id}) <${AUTH_LABEL[t.authState ?? "unknown"] ?? "auth?"}>${t.blocked?.length ? ` [${t.blocked.length} blocked]` : ""} [${APP_CLASSES.length}/${APP_CLASSES.length}]${t.note ? ` — ${clip(t.note.replace(/\n/g, " / "), 120)}` : ""}`);
    if (done.length > 40) doneLines.push(`  …and ${done.length - 40} more fully-covered targets`);
    tgts = [...openLines, ...doneLines].join("\n") || "  (none)";
  }
  const domains = v.scope?.domains ?? [];
  const gap = v.scope?.gap ?? [];
  const scopeLine = domains.length > 1
    ? `SCOPE BREADTH: ${domains.length - gap.length}/${domains.length} in-scope domains have a target` +
      (gap.length ? ` — untouched: ${gap.slice(0, 10).join(", ")}${gap.length > 10 ? `, +${gap.length - 10} more` : ""}` : " — all reached")
    : "";
  return [
    `PHASE: ${phase}  (open targets: ${open.length}, covered: ${done.length})`,
    PHASE_BLURB[phase],
    ...(scopeLine ? [scopeLine] : []),
    ``,
    `RECON CHECKLIST (target "${RECON_TARGET}") — [x] done, [ ] pending:`,
    rc,
    ``,
    `TARGETS — <auth state>, per-app checklist: [x] clean · [!] finding · [~] blocked/needs-creds · [-] n/a · [ ] pending:`,
    tgts,
  ].join("\n");
}

server.registerTool("plan_get", {
  title: "Read the coverage board",
  description: "Show the current phase, the recon checklist, and every target with its per-app checklist. " +
    "This is your external memory and your to-do list: call it whenever you are deciding what to do next, " +
    "especially after enumeration, so you work through the targets instead of stalling on a long host list.",
  inputSchema: {},
}, async () => ok(renderBoard()));

server.registerTool("target_add", {
  title: "Register a target to test",
  description: "After recon, register one application (or one cluster of like applications) as a target to work " +
    "through. Register targets at application/cluster granularity — one per app or per group of identical apps — " +
    "NOT one per raw host. Each target carries the per-app checklist you must cover. Returns its id.",
  inputSchema: {
    name: z.string().describe("Short name, e.g. \"customer portal\" or \"TYPO3 marketing sites (x12)\""),
    kind: z.enum(["app", "cluster", "host"]).optional(),
    hosts: z.array(z.string()).optional().describe("The hosts/urls this target covers"),
    tech: z.string().optional().describe("Stack/fingerprint, e.g. \"Django + nginx, PostgreSQL\""),
    note: z.string().optional().describe("What you already know about it (seeds the correlation pass)"),
    auth_state: z.enum(["unknown", "unauthenticated", "credentialed", "auth_wall"]).optional()
      .describe("Can you get in? unauthenticated = app is fully public; credentialed = you have a session; auth_wall = core is behind a login you lack creds for. Refine it later with operator_app_map."),
  },
}, async ({ name, kind, hosts, tech, note, auth_state }) => {
  const id = store.addTarget(SESSION!, { name, kind, hosts, tech, note, authState: auth_state });
  store.logEvent(SESSION!, "target.add", { id, name, kind: kind ?? "app", auth_state: auth_state ?? "unknown" }, "target_add");
  store.syncIntents(SESSION!);
  const matched = store.matchedSkills(`${tech ?? ""} ${note ?? ""}`);
  const skillLine = matched.length
    ? ` This target matches ${matched.length === 1 ? "a skill" : "skills"}: ${matched.map((s) => s.id).join(", ")} — load ${matched.length === 1 ? "it" : "each"} with operator_skill("${matched[0]!.id}") and follow it before marking its classes clean.`
    : "";
  return ok(`target ${id} — "${name}". Now MAP the app with operator_app_map (its features, roles, and object types/ids to test for IDOR/BOLA), then cover each class with operator_coverage_record: ${APP_KEYS.join(", ")}.${skillLine}`);
});

server.registerTool("app_map", {
  title: "Map an application's functionality",
  description: "Build the application model for a target: what it DOES, not just which hosts it has. Record the " +
    "features/workflows you find, the roles that exist, the object types and sample ids worth testing for " +
    "IDOR/BOLA (deal ids, user ids, report ids…), and your auth state. This is how you stop treating an app as a " +
    "host to curl and start treating it as an app to exercise. Call it repeatedly as you learn more — arrays merge. " +
    "A real access-control / business-logic test needs this map first; coverage on those classes is weak without it.",
  inputSchema: {
    target: z.string().describe("The target id from operator_target_add"),
    features: z.array(z.object({ name: z.string(), note: z.string().optional() })).optional()
      .describe("Features/workflows you found, e.g. {name:\"invoice export\", note:\"GET /invoices/:id.pdf\"}"),
    objects: z.array(z.object({ type: z.string(), id: z.string().optional(), note: z.string().optional() })).optional()
      .describe("Object types + a real sample id to pivot on for IDOR/BOLA, e.g. {type:\"invoiceId\", id:\"10432\"}"),
    roles: z.array(z.string()).optional().describe("Roles the app has, e.g. [\"admin\",\"member\",\"guest\"]"),
    auth_state: z.enum(["unknown", "unauthenticated", "credentialed", "auth_wall"]).optional()
      .describe("Update your auth posture for this app"),
  },
}, async ({ target, features, objects, roles, auth_state }) => {
  if (!store.getTarget(SESSION!, target))
    return refuse(`unknown target "${target}". Register it with operator_target_add first. See operator_plan_get.`);
  store.setAppMap(SESSION!, target, { features, objects, roles, authState: auth_state });
  store.logEvent(SESSION!, "app.map", { target, features: features?.length ?? 0, objects: objects?.length ?? 0, roles: roles?.length ?? 0, auth_state }, "app_map");
  store.syncIntents(SESSION!);
  const t = store.planView(SESSION!).targets.find((x) => x.id === target);
  const f = t?.features.length ?? 0, o = t?.objects.length ?? 0, r = t?.roles.length ?? 0;
  const hint = o === 0 ? " No object ids yet — find real ids (from the UI, API responses, or JS) so you can actually test access control." : "";
  return ok(`mapped "${t?.name ?? target}" <${AUTH_LABEL[t?.authState ?? "unknown"]}> — ${f} feature(s), ${o} object type(s), ${r} role(s).${hint}`);
});

// Strip HTTP response headers to the JSON body, then parse. Accepts a bare JSON string too.
function bodyOf(resp: string): string {
  const t = (resp ?? "").trim();
  if (/^HTTP\//.test(t)) { const i = t.indexOf("\r\n\r\n"); if (i >= 0) return t.slice(i + 4); const j = t.indexOf("\n\n"); if (j >= 0) return t.slice(j + 2); }
  return t;
}
function extractJson(s: string): unknown {
  try { return JSON.parse(s.trim()); } catch { /* fall through: slice to the first {/[ … last }/] */ }
  const t = s.trim();
  const start = Math.min(...[t.indexOf("{"), t.indexOf("[")].filter((i) => i >= 0));
  const end = Math.max(t.lastIndexOf("}"), t.lastIndexOf("]"));
  if (Number.isFinite(start) && end > start) return JSON.parse(t.slice(start, end + 1));
  throw new Error("not JSON");
}

server.registerTool("ingest_spec", {
  title: "Ingest an API spec (OpenAPI/Swagger or GraphQL) into the app map",
  description: "Turn an API description you already have into the app map, so EVERY endpoint becomes a concrete, tracked " +
    "intent in operator_next — one per operation × class — instead of you having to remember them. Give the target id, the " +
    "kind, and EITHER the raw spec JSON in `doc` OR a `url` to fetch in scope. Use it the moment you find an OpenAPI/Swagger " +
    "document (e.g. /api/docs, /openapi.json, /swagger.json, /v2/api-docs) or run a GraphQL __schema introspection query: a " +
    "spec names endpoints and parameters that are NOT linked from the UI, and this is how you reach ALL of them instead of the " +
    "handful you'd test by hand. The per-endpoint intents it creates stay open until you test and close each one.",
  inputSchema: {
    target: z.string().describe("The target id from operator_target_add"),
    kind: z.enum(["openapi", "graphql"]).describe("openapi = OpenAPI/Swagger JSON; graphql = a GraphQL __schema introspection result"),
    doc: z.string().optional().describe("The raw spec JSON (the OpenAPI/Swagger document, or the GraphQL introspection result). Paste the JSON body."),
    url: z.string().optional().describe("Instead of doc: a URL operator fetches in scope and parses, e.g. http://host/openapi.json"),
  },
}, async ({ target, kind, doc, url }) => {
  if (!store.getTarget(SESSION!, target))
    return refuse(`unknown target "${target}". Register it with operator_target_add first. See operator_plan_get.`);
  let text = (doc ?? "").trim();
  if (!text && url) {
    if (!inScope(url, scopeNow())) return refuse(`${url} is out of scope; nothing was fetched. Check operator_scope_get.`);
    try { const x = await sendHttp({ url, method: "GET", timeoutMs: 20000 }); text = bodyOf(x.response); }
    catch (e) { return refuse(`couldn't fetch ${url}: ${String((e as { message?: string })?.message ?? e)}`); }
  }
  if (!text) return refuse(`give me the spec: pass doc (the JSON) or url (to fetch it in scope).`);
  let parsed: unknown;
  try { parsed = extractJson(text); }
  catch { return refuse(`couldn't parse that as JSON — paste the raw ${kind} document, or check the url returns JSON.`); }
  const map = ingest(kind, parsed);
  if (!map.endpoints.length)
    return refuse(`no endpoints found in that ${kind} document — is it the right spec? (openapi expects a .paths object; graphql expects a __schema introspection result with its query/mutation types).`);
  store.setAppMap(SESSION!, target, { features: map.features, objects: map.objects });
  store.logEvent(SESSION!, "spec.ingest", { target, kind, endpoints: map.endpoints.length, objects: map.objects.length }, "ingest_spec");
  store.syncIntents(SESSION!);
  const open = store.openScopedIntents(SESSION!);
  return ok(`ingested ${map.endpoints.length} endpoint(s) and ${map.objects.length} IDOR object(s) from the ${kind} spec into "${target}". ` +
    `operator_next now holds a concrete intent per endpoint — ${open} open lead(s). Work the top ones and close each with ` +
    `operator_intent close as you finish it; the run won't call itself done while per-endpoint leads are still open.`);
});

server.registerTool("ingest_crawl", {
  title: "Ingest raw crawler / content-brute output into the app map",
  description: "Paste the OUTPUT of a crawl or content brute-force (katana, ffuf, gau, waybackurls, hakrawler, gospider, " +
    "dirsearch, or any list of URLs/paths) and operator turns it into tracked endpoints — one concrete, per-endpoint intent " +
    "in operator_next per class — instead of the URLs dying in your scratch output. This is how a katana/ffuf run actually " +
    "feeds your frontier: run the tool, then pipe its output here. Numeric/uuid id path segments collapse to {id} (so " +
    "/orders/1001 and /orders/1002 become one /orders/{id} lead and its IDOR object), query params become the endpoint's " +
    "inputs, and static assets (.js/.css/images) are dropped. Each line may be a bare URL, a bare /path, or \"METHOD url\".",
  inputSchema: {
    target: z.string().describe("The target id (from operator_target_add) whose app this crawl covers"),
    output: z.string().describe("The raw crawler/brute output — paste it whole, one URL or path per line (stdout of katana/ffuf/gau/…)"),
    tool: z.string().optional().describe("Which tool produced it (katana/ffuf/gau/…) — for the log only"),
  },
}, async ({ target, output, tool }) => {
  if (!store.getTarget(SESSION!, target))
    return refuse(`unknown target "${target}". Register it with operator_target_add first. See operator_plan_get.`);
  const text = (output ?? "").trim();
  if (!text) return refuse(`give me the crawl output: paste the URLs/paths the tool printed (one per line).`);
  const map = crawlToMap(text);
  if (!map.endpoints.length)
    return refuse(`no endpoints found in that output — paste the raw URL/path list a crawler printed (katana/gau/ffuf/…). Lines that are bare URLs, bare /paths, or "METHOD url" all work; static assets (.js/.css/images) are dropped.`);
  store.setAppMap(SESSION!, target, { features: map.features, objects: map.objects });
  store.logEvent(SESSION!, "crawl.ingest", { target, tool: tool ?? "", endpoints: map.endpoints.length, objects: map.objects.length }, "ingest_crawl");
  store.syncIntents(SESSION!);
  const open = store.openScopedIntents(SESSION!);
  return ok(`ingested ${map.endpoints.length} endpoint(s) and ${map.objects.length} IDOR object(s) from the crawl into "${target}". ` +
    `operator_next now holds a concrete intent per endpoint — ${open} open lead(s). Work the top ones and close each with ` +
    `operator_intent close as you test it; the run won't call itself done while per-endpoint leads are still open.`);
});

server.registerTool("browser_map", {
  title: "Explore a web app in a real browser and map it",
  description: "Drive a real headless Chromium to EXPLORE an application the way a user's browser does — render it, " +
    "run its JavaScript, and crawl a few same-origin pages from the url. Use it on ANY web app before you test it, " +
    "and ALWAYS on a single-page app: curl only sees the empty JS shell, so without this you are blind to the real " +
    "attack surface. It returns the API calls the app actually fires (XHR/fetch), its forms and login, in-app routes, " +
    "object ids worth testing for IDOR/BOLA, auth signals and console errors, and attaches a screenshot of each page " +
    "as evidence. Discovered endpoints are recorded as assets; pass a target id to also seed its app map (objects + " +
    "auth state). Then test the endpoints it finds with operator_http_request and record the app model with operator_app_map.",
  inputSchema: {
    url: z.string().describe("The app's entry URL (in scope), e.g. https://portal.example.com/"),
    target: z.string().optional().describe("Target id from operator_target_add — seeds its app map with what the browser finds"),
    max_pages: z.number().min(1).max(15).optional().describe("Same-origin pages to crawl (default 6)"),
    wait_ms: z.number().min(200).max(8000).optional().describe("How long to wait for network idle per page, ms (default 1500)"),
  },
}, async ({ url, target, max_pages, wait_ms }) => {
  if (!inScope(url, scopeNow())) return refuse(`${url} is out of scope; nothing was opened. Check operator_scope_get.`);
  if (target && !store.getTarget(SESSION!, target)) return refuse(`unknown target "${target}". Register it with operator_target_add first.`);
  const outDir = join(store.workspaceDir(SESSION!), "shots");
  try { mkdirSync(outDir, { recursive: true }); } catch { /* best effort */ }
  const runner = join(import.meta.dir, "..", "scripts", "browser-map.cjs");
  let res: any;
  try {
    const proc = Bun.spawn([process.execPath, runner, JSON.stringify({ url, maxPages: max_pages ?? 6, waitMs: wait_ms ?? 1500, outDir })], { stdout: "pipe", stderr: "pipe" });
    const killer = setTimeout(() => { try { proc.kill(); } catch { /* already gone */ } }, 180_000);
    const text = await new Response(proc.stdout).text();
    await proc.exited; clearTimeout(killer);
    res = JSON.parse(text.trim() || "{}");
  } catch (e: any) {
    return refuse(`browser exploration failed to run: ${e?.message ?? e}. Chromium/node may be unavailable here — fall back to operator_http_request.`);
  }
  if (!res?.ok) return refuse(`browser could not open ${url}: ${res?.err ?? "unknown error"}. Fall back to operator_http_request.`);

  let shots = 0;
  for (const p of res.pages ?? []) if (p.shot) { store.attachScreenshot({ sessionId: SESSION!, path: p.shot, caption: `${p.title ?? ""} ${p.url}`.trim() }); shots++; }
  const assets = [
    ...(res.api ?? []).map((a: any) => ({ kind: "endpoint" as const, value: `${a.method} ${a.url}`, meta: { status: a.status } })),
    ...(res.links ?? []).map((l: string) => ({ kind: "url" as const, value: l })),
  ];
  const nAssets = assets.length ? store.recordAssets(SESSION!, assets) : 0;
  if (target) {
    const a = res.auth ?? {};
    const authState = a.tokenStored ? "credentialed" : (a.loginForm || a.saw401) ? "auth_wall" : "unauthenticated";
    // The endpoints the browser actually fired become tracked FEATURES (one frontier lead per
    // endpoint × class), not just assets — this is the crawl feeding the graph directly.
    const apiFeatures = crawlToMap((res.api ?? []).map((x: any) => `${x.method ?? "GET"} ${x.url}`).join("\n")).features;
    store.setAppMap(SESSION!, target, {
      features: apiFeatures,
      objects: (res.objects ?? []).map((o: any) => ({ type: o.type, id: o.id, note: "seen in a browser API call" })),
      authState,
    });
  }
  store.logEvent(SESSION!, "browser.map", { url, pages: res.pages?.length ?? 0, api: res.api?.length ?? 0, shots, assets: nAssets, auth: res.auth }, "browser_map");

  const a = res.auth ?? {};
  const apiLines = (res.api ?? []).slice(0, 15).map((x: any) => `  ${x.method} ${x.url}${x.status != null ? ` [${x.status}]` : ""}`).join("\n");
  const objs = (res.objects ?? []).map((o: any) => `${o.type}#${o.id}`).join(", ");
  const authLine = a.loginForm ? "a login form is present" : a.tokenStored ? "a token is stored (looks authenticated)" : a.saw401 ? "saw 401/403 (walled)" : "no login seen (public)";
  // What the browser actually rendered — so a text-only model READS the app
  // (headings, visible copy, button labels) instead of guessing from an empty shell.
  const pageDigest = (res.pages ?? []).filter((p: any) => p.text || p.headings?.length || p.controls?.length).slice(0, 4).map((p: any) => {
    const head = (p.headings ?? []).slice(0, 6).join(" · ");
    const ctrls = (p.controls ?? []).slice(0, 8).join(", ");
    const body = (p.text ?? "").replace(/\s+/g, " ").slice(0, 320);
    return `  • ${p.title || p.url}${head ? ` — ${head}` : ""}${ctrls ? `\n    controls: ${ctrls}` : ""}${body ? `\n    ${body}` : ""}`;
  }).join("\n");
  const lines = [
    `Explored ${res.pages?.length ?? 0} page(s) of ${url}; attached ${shots} screenshot(s); recorded ${nAssets} asset(s).`,
    `Auth: ${authLine}.${res.consoleErrors?.length ? ` ${res.consoleErrors.length} console error(s).` : ""}`,
    pageDigest ? `What the pages render (read this — it is the app's real surface):\n${pageDigest}` : "",
    apiLines ? `API calls the app fires (test these with operator_http_request):\n${apiLines}` : "No XHR/fetch seen — crawl more pages or trigger the app's actions.",
    objs ? `Object ids for IDOR/BOLA: ${objs}` : "",
    res.forms?.length ? `${res.forms.length} form(s) found — test their inputs.` : "",
    `Now record what this app DOES with operator_app_map (features, roles) and test the endpoints above.${a.loginForm ? " A login is just one feature — if you can't get in, test everything else the app exposes (public API, objects, uploads, workflows)." : ""}`,
  ].filter(Boolean);
  return ok(lines.join("\n"));
});

// One headless-Chromium visit via the browser runner; returns the parsed runner JSON ({ok, pages, api,
// links, objects, auth, ...}) or {ok:false, err}. Shared by operator_explore_hosts' per-host fan-out.
async function browserVisit(url: string, maxPages: number, waitMs: number): Promise<any> {
  const outDir = join(store.workspaceDir(SESSION!), "shots");
  try { mkdirSync(outDir, { recursive: true }); } catch { /* best effort */ }
  const runner = join(import.meta.dir, "..", "scripts", "browser-map.cjs");
  const proc = Bun.spawn([process.execPath, runner, JSON.stringify({ url, maxPages, waitMs, outDir })], { stdout: "pipe", stderr: "pipe" });
  const killer = setTimeout(() => { try { proc.kill(); } catch { /* already gone */ } }, 120_000);
  try {
    const text = await new Response(proc.stdout).text();
    await proc.exited; clearTimeout(killer);
    return JSON.parse(text.trim() || "{}");
  } catch (e: any) { clearTimeout(killer); try { proc.kill(); } catch { /* gone */ } return { ok: false, err: String(e?.message ?? e) }; }
}

const EXPLORE_CAP_DEFAULT = 120, EXPLORE_CONCURRENCY = 4, EXPLORE_DEEP_PAGES = 5;
server.registerTool("explore_hosts", {
  title: "Browser-explore every live host of a target — operator drives the fan-out",
  description: "Operator itself opens EVERY live host bound to a target in a real headless browser: a screenshot + probe of each " +
    "(so no host is invisible) and a deep multi-page crawl once per DISTINCT app, feeding every endpoint/object it finds into your " +
    "frontier. This is how you cover a cluster of hundreds of hosts WITHOUT hand-calling operator_browser_map per host — give the " +
    "target id and operator fans out itself, bounded and resumable: it skips hosts already explored, so call it again to continue the " +
    "rest. Run it on every cluster during recon. A host that is only HTTP-probed is not explored; the run will not finish while a " +
    "cluster's live hosts have never been opened in a browser.",
  inputSchema: {
    target: z.string().describe("Target id (from operator_target_add) whose live hosts to browser-explore"),
    max_hosts: z.number().min(1).max(1000).optional().describe("Hosts to visit THIS call (default 120). Call again on the same target to continue the rest."),
    deep_pages: z.number().min(1).max(15).optional().describe("Pages to crawl for a distinct-app representative (default 5)"),
  },
}, async ({ target, max_hosts, deep_pages }) => {
  if (!store.getTarget(SESSION!, target)) return refuse(`unknown target "${target}". Register it with operator_target_add first. See operator_plan_get.`);
  const allHosts = store.targetHostList(SESSION!, target);
  if (!allHosts.length) return refuse(`target "${target}" has no hosts attached. Attach its live hosts with operator_target_hosts (or operator_sweep, which attaches the live ones it probes) first, then explore them.`);
  const explored = store.exploredHostSet(SESSION!, target);
  const { toVisit, remaining } = planExplore(allHosts, explored, max_hosts ?? EXPLORE_CAP_DEFAULT);
  if (!toVisit.length) return ok(`all ${allHosts.length} host(s) of "${target}" are already explored — nothing to do.`);
  const scope = scopeNow();
  const seenDeep = new Set<string>();
  const checks: { host: string; cls: string; outcome: string; evidence?: string }[] = [];
  let shots = 0, deep = 0, reached = 0, dead = 0, oos = 0, idx = 0;
  const worker = async () => {
    while (idx < toVisit.length) {
      const host = toVisit[idx++]!;
      const url = `https://${host}/`;
      if (!inScope(url, scope)) { oos++; checks.push({ host, cls: "explored", outcome: "na", evidence: "out of scope" }); continue; }
      let probe;
      try { const x = await sendHttp({ url, method: "GET", timeoutMs: 8000 }); probe = baselineOf(x.status, x.response ?? ""); }
      catch { probe = baselineOf(null, ""); }
      const fp = appFingerprint(probe);
      const depth = depthFor(fp, probe, seenDeep);
      const res = await browserVisit(url, depth === "deep" ? (deep_pages ?? EXPLORE_DEEP_PAGES) : 1, 1500);
      if (res?.ok) {
        reached++;
        for (const p of res.pages ?? []) if (p.shot) { store.attachScreenshot({ sessionId: SESSION!, path: p.shot, caption: `${p.title ?? ""} ${p.url}`.trim() }); shots++; }
        const assets = [
          ...(res.api ?? []).map((a: any) => ({ kind: "endpoint" as const, value: `${a.method} ${a.url}`, meta: { status: a.status } })),
          ...(res.links ?? []).map((l: string) => ({ kind: "url" as const, value: l })),
        ];
        if (assets.length) store.recordAssets(SESSION!, assets);
        if (depth === "deep") {
          deep++;
          const feats = crawlToMap((res.api ?? []).map((x: any) => `${x.method ?? "GET"} ${x.url}`).join("\n")).features;
          const objs = (res.objects ?? []).map((o: any) => ({ type: o.type, id: o.id, note: "seen in a browser API call" }));
          if (feats.length || objs.length) store.setAppMap(SESSION!, target, { features: feats, objects: objs });
        }
      } else if (probe.status == null) dead++;
      checks.push({ host, cls: "explored", outcome: exploreOutcome(probe), evidence: `${probe.status ?? "no-response"} ${probe.title} [${probe.tech}] ${depth}`.replace(/\s+/g, " ").trim().slice(0, 200) });
    }
  };
  await Promise.all(Array.from({ length: Math.min(EXPLORE_CONCURRENCY, toVisit.length) }, worker));
  store.recordHostChecks(SESSION!, target, checks);
  store.syncIntents(SESSION!);
  store.logEvent(SESSION!, "explore.hosts", { target, visited: toVisit.length, deep, shots, dead, oos, remaining }, "explore_hosts");
  const doneNow = store.exploredHostSet(SESSION!, target).size;
  return ok(`explored ${toVisit.length} host(s) of "${target}" — ${reached} reachable, ${deep} distinct app(s) deep-crawled, ${shots} screenshot(s), ${dead} dead${oos ? `, ${oos} out of scope` : ""}. ` +
    `${doneNow}/${allHosts.length} of the cluster now explored.` +
    (remaining > 0 ? ` ${remaining} host(s) left — call operator_explore_hosts again on this target to continue.` : ` Cluster fully explored.`));
});

server.registerTool("skill", {
  title: "Load an attack skill (prescriptive playbook)",
  description: "operator ships skills: step-by-step attack playbooks for specific stacks and techniques (GraphQL, " +
    "Auth/SSO, source & secrets, framework stacks). You are driving cheap compute — do NOT improvise deep technique. " +
    "When a target matches a skill (operator_target_add and operator_plan_get tell you which), load it here and follow " +
    "it exactly, through to its ESCALATE & RECORD step. Call with no argument to list every skill; call with an id or a " +
    "tech keyword (e.g. \"graphql\", \"entra\", \"laravel\") to get the full playbook.",
  inputSchema: {
    query: z.string().optional().describe("A skill id or a tech keyword. Omit to list all skills."),
  },
}, async ({ query }) => {
  if (!query?.trim()) {
    // Compact menu: id + one-line summary only (no titles/triggers), so listing the whole
    // library stays cheap. The plan board and target_add already name the matching skill, so the
    // model rarely needs this — it's a fallback index, not something to pass around.
    const list = store.listSkills().filter((s) => s.enabled).map((s) => `  • ${s.id} — ${s.summary}`).join("\n");
    return ok(`Skills (load one with operator_skill("<id>")):\n${list || "  (none configured)"}`);
  }
  const s = store.resolveSkillFor(query);
  if (!s) {
    // Log the miss — the evidence-backed backlog of skills worth adding (a skill-gap backlog).
    store.recordSkillMiss(SESSION!, query);
    store.logEvent(SESSION!, "skill.miss", { query: query.slice(0, 128) }, "skill");
    const near = store.matchedSkills(query).map((x) => x.id);
    return refuse(`no skill for "${query}".${near.length ? ` Closest: ${near.join(", ")}.` : ""} Call operator_skill with no argument to list all. (Your request was logged so a skill for it can be added.)`);
  }
  store.logEvent(SESSION!, "skill.loaded", { id: s.id, title: s.title }, "skill");
  return ok(`SKILL "${s.id}" — ${s.title}\n\n${s.body}`);
});

server.registerTool("coverage_record", {
  title: "Record a checklist check",
  description: "Record that you examined one risk class on a target — INCLUDING when you found nothing, so an " +
    "absent finding is never read as untested. outcome: 'clean' (tested, no issue — give evidence: an " +
    "operator_http_request exchange id or the command you ran), 'found' (issue — record the finding too and " +
    "reference it), 'blocked' (you actually attacked it and genuinely could not get through from here — a WAF, a " +
    "role you lack, a login with no way past — with evidence of what you tried), or 'na' (not applicable — say why " +
    "in note). A login is just one feature: if you can't get in, keep testing everything else the app exposes. Use " +
    "target \"" + RECON_TARGET + "\" with a recon class during recon, or a target id with an app class during testing.",
  inputSchema: {
    target: z.string().describe(`A target id, or "${RECON_TARGET}" for the global recon checklist`),
    class: z.string().describe(`Recon: ${RECON_KEYS.join("|")}. App: ${APP_KEYS.join("|")}`),
    outcome: z.enum(["clean", "found", "blocked", "na"]),
    evidence: z.string().optional().describe("For clean/found/blocked: an exchange id, finding id, or the exact command+result (for blocked, what you tried and why it didn't get through)"),
    note: z.string().optional().describe("For na: why it doesn't apply. Otherwise a short line of what you learned (kept for correlation)"),
  },
}, async ({ target, class: cls, outcome, evidence, note }) => {
  const recon = target === RECON_TARGET;
  const allowed = recon ? RECON_KEYS : APP_KEYS;
  if (!recon && !store.getTarget(SESSION!, target))
    return refuse(`unknown target "${target}". Register it with operator_target_add first, or use "${RECON_TARGET}" for recon. See operator_plan_get.`);
  if (!allowed.includes(cls))
    return refuse(`"${cls}" is not a ${recon ? "recon" : "per-app"} class. Use one of: ${allowed.join(", ")}.`);
  if (outcome === "blocked" && recon)
    return refuse(`'blocked' is for an app class you couldn't get through, not for recon. Use 'clean' or 'na' on recon classes.`);
  if ((outcome === "clean" || outcome === "blocked") && !evidence?.trim())
    return refuse(`a ${outcome} result needs evidence — cite the operator_http_request exchange id (or exact command and output)${outcome === "blocked" ? ` showing what you tried against ${cls} and why it didn't get through` : ` that shows you actually tested ${cls}`}. Otherwise record it as 'na' with a reason.`);
  if (outcome === "clean" && isDiscoveryClass(cls) && !discoveryEvidenceOk(evidence))
    return refuse(`a clean "${cls}" result must show WHAT you enumerated — name the tool or wordlist and how many, e.g. "ffuf: 5000 paths from a wordlist, 3 found" or "subfinder: 300 subdomains, 40 live". A bare "nothing found" is not proof you looked; enumerate properly first, or record 'na' with a reason.`);
  // route_discovery = a real crawl + a content brute-force, run on the app up front. operator_probe_paths
  // (a short curated walk) is not enough on its own — katana and ffuf are what actually map the surface.
  if (outcome === "clean" && cls === "route_discovery" && !routeDiscoveryEvidenceOk(evidence))
    return refuse(`route_discovery is a crawl + a content brute-force, not a path peek. A clean result must show you actually CRAWLED the app and BRUTE-FORCED its paths — name the tool and a count, e.g. "katana: crawled 240 urls, 12 params" or "ffuf -w paths.txt: 4600 paths, 3 hits (/admin, /.git, /backup)". operator_probe_paths alone is not enough — run katana AND ffuf. If there is genuinely nothing to crawl (e.g. a single JSON endpoint), record 'na' with that reason.`);
  // misconfig = an exposure scan actually ran. nuclei's exposure/misconfig templates are the tool; a
  // bare "looked, nothing found" doesn't prove a scan happened.
  if (outcome === "clean" && cls === "misconfig" && !misconfigEvidenceOk(evidence))
    return refuse(`a clean misconfig result must show an exposure scan actually ran against this app — nuclei's exposure/misconfig templates (or an equivalent sweep), with a count, e.g. "nuclei -tags exposure,config,backup,files,panel: 180 templates, 0 hits" or "probed /.git /.env /actuator /swagger /server-status: none exposed (5 checked)". Run nuclei exposures up front; don't mark misconfig clean without it. Or 'na' with a reason.`);
  if (outcome === "na" && !note?.trim())
    return refuse(`'na' needs a reason in note — say why ${cls} does not apply to this target.`);
  store.recordCoverage(SESSION!, { targetId: target, cls, outcome, evidence, note });
  if (!recon && note?.trim()) store.appendTargetNote(SESSION!, target, `[${cls}] ${note.trim()}`);
  store.logEvent(SESSION!, "coverage.record", { target, class: cls, outcome }, "coverage_record");
  store.syncIntents(SESSION!); // the class is covered → its frontier intents clear
  const v = store.planView(SESSION!);
  const left = recon ? v.recon.pending : (v.targets.find((t) => t.id === target)?.pending ?? []);
  const where = recon ? "recon" : `"${v.targets.find((t) => t.id === target)?.name ?? target}"`;
  return ok(left.length ? `recorded. Still uncovered on ${where}: ${left.join(", ")}.` : `recorded — ${where} is fully covered.`);
});

server.registerTool("next", {
  title: "Pull the next things to test (the frontier)",
  description: "Your work queue. Returns the top open INTENTS — concrete, ranked directions to test (\"IDOR on " +
    "orders#1001\", \"work the login/SSO surface\"), derived from the apps and objects you've mapped. Call it " +
    "whenever you're deciding what to do next: do these instead of re-scanning the surface. Testing a class and " +
    "recording it with operator_coverage_record clears its intents automatically; found a new lead? add it with " +
    "operator_intent so it isn't lost. When several targets are open, fan out — one worker per target (spawn a " +
    "subagent for each and give it that target's id), and work a single target yourself.",
  inputSchema: {
    limit: z.number().int().min(1).max(20).optional().describe("How many intents to return (default 6)"),
  },
}, async ({ limit }) => {
  const rows = store.frontier(SESSION!, limit ?? 6);
  const counts = store.intentCounts(SESSION!);
  if (!rows.length) {
    return ok(`The frontier is empty — no open intents. ${counts.done} done. Either map more of the apps ` +
      `(operator_browser_map / operator_app_map surface new objects and features to test), or if every target is ` +
      `covered, do the correlation pass and finish. operator_plan_get shows the board.`);
  }
  // group by target so a worker can take one target's slice
  const byTarget = new Map<string, typeof rows>();
  for (const r of rows) { const a = byTarget.get(r.targetName) ?? []; a.push(r); byTarget.set(r.targetName, a); }
  const blocks = [...byTarget.entries()].map(([name, rs]) =>
    `${name}:\n${formatFrontier(rs.map((r) => ({ title: r.title, rationale: r.rationale })), rs.length)}`).join("\n");
  const targetsOpen = new Set(rows.map((r) => r.targetName)).size;
  const fanout = targetsOpen >= 2
    ? `\n\n${targetsOpen} targets have open work. Fan out: spawn one worker per target (pass its target id) and have ` +
      `each call operator_next and burn down its own slice; work a single target yourself. Subagent cap applies.`
    : "";
  return ok(`Frontier — ${counts.open + counts.active} open, ${counts.done} done. Top intents:\n${blocks}\n\n` +
    `Pick the top one, test it to a result, then operator_coverage_record the class (which clears it). ` +
    `Don't go back to breadth-scanning while concrete intents sit here.${fanout}`);
});

server.registerTool("intent", {
  title: "Add or close a frontier intent",
  description: "Write back to the frontier. op 'add': you discovered a concrete new direction worth testing " +
    "(a new endpoint, parameter, object, or idea) — record it so it isn't lost and it gets ranked into operator_next. " +
    "op 'close': you finished one — 'done' (handled, e.g. you recorded a finding or coverage) or 'refuted' (tested, " +
    "no bug). Note: recording coverage on a class already clears that class's intents, so use close mainly for " +
    "intents you added yourself.",
  inputSchema: {
    op: z.enum(["add", "close"]),
    title: z.string().optional().describe("For add: the concrete thing to test, e.g. \"Test SSTI in the invoice template name\""),
    target: z.string().optional().describe("For add: the target id this is about (optional)"),
    class: z.string().optional().describe(`For add: anchor it to a class so coverage can close it — one of ${APP_KEYS.join("|")} (optional)`),
    rationale: z.string().optional().describe("For add: why it's worth testing"),
    id: z.string().optional().describe("For close: the intent id from operator_next"),
    result: z.enum(["done", "refuted"]).optional().describe("For close: done (handled) or refuted (tested, no bug)"),
    note: z.string().optional().describe("For close: one line on the outcome"),
  },
}, async ({ op, title, target, class: cls, rationale, id, result, note }) => {
  if (op === "add") {
    if (!title?.trim()) return refuse(`add needs a title — the concrete thing to test.`);
    if (cls && !APP_KEYS.includes(cls)) return refuse(`"${cls}" is not an app class. Use one of: ${APP_KEYS.join(", ")}, or omit it.`);
    if (target && target !== RECON_TARGET && !store.getTarget(SESSION!, target))
      return refuse(`unknown target "${target}". Omit it or use a target id from operator_plan_get.`);
    const newId = store.addIntent(SESSION!, { title: title.trim(), targetId: target, cls, rationale });
    if (!newId) return ok(`already on the frontier — not duplicated.`);
    store.logEvent(SESSION!, "intent.add", { id: newId, title: title.trim(), target: target ?? "", class: cls ?? "" }, "intent");
    return ok(`added intent ${newId} to the frontier. It'll surface in operator_next.`);
  }
  if (!id?.trim()) return refuse(`close needs the intent id (from operator_next).`);
  const okd = store.closeIntent(SESSION!, id.trim(), result === "refuted" ? "refuted" : "done", note);
  if (!okd) return refuse(`no open intent with id "${id}" — it may already be closed. operator_next shows open ones.`);
  store.logEvent(SESSION!, "intent.close", { id: id.trim(), result: result ?? "done" }, "intent");
  return ok(`closed intent ${id} (${result ?? "done"}).`);
});

await server.connect(new StdioServerTransport());
