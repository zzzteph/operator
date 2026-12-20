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
import { SCOPE_RULES, scopeKindLabel, type ScopeEntry } from "./scope.ts";

const SESSION = process.env.OPERATOR_SESSION;
if (!SESSION) { console.error("recorder-mcp: OPERATOR_SESSION not set"); process.exit(1); }
store.open();

const ok = (text: string) => ({ content: [{ type: "text" as const, text }] });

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

server.registerTool("finding_record", {
  title: "Record a confirmed finding",
  description: "Record a concrete vulnerability you have evidence for. Link it to the hypothesis it confirms.",
  inputSchema: {
    severity: z.enum(["info", "low", "medium", "high", "critical"]),
    detail: z.string(),
    hypothesis_id: z.string().optional(),
    request: z.string().optional(),
    response: z.string().optional(),
  },
}, async ({ severity, detail, hypothesis_id, request, response }) => {
  const id = store.recordFinding({ sessionId: SESSION!, hypothesisId: hypothesis_id, severity, detail, request, response });
  store.logEvent(SESSION!, "finding.record", { id, severity }, "finding_record");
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
  const s = store.getSession(SESSION!);
  const scope = JSON.parse(s?.scope_json || "[]") as ScopeEntry[];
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
