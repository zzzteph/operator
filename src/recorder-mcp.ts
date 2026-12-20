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
    "Findings without such evidence are refused. Link it to the hypothesis it confirms.",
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
  },
}, async ({ severity, detail, hypothesis_id, exchange_ids, impact, reproduce, command, output, request, response }) => {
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
  return ok(id);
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

await server.connect(new StdioServerTransport());
