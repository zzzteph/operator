/**
 * orchestrator — drives one opencode session per operator session. It writes the
 * per-session opencode config (an OpenAI-compatible provider, so Chinese
 * endpoints like DeepSeek/Qwen/GLM/Kimi work by base URL + model id), connects
 * the recorder MCP, seeds the briefing, then streams opencode's events into the
 * store: cost, tool calls, findings-via-recorder, done/failed. Spend is recorded
 * and shown live; the UI's Stop (AbortController) is how a run ends early.
 *
 * The agent decides everything about the pentest. We only brief it, bound it,
 * and record what it reports. Needs a configured model/provider to run; without
 * one, start() throws and the server reports that cleanly.
 */
import * as OpenCodeSDK from "@opencode/sdk";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import * as store from "./store.ts";
import * as log from "./log.ts";
import { verifyProvider } from "./verify.ts";
import { SCOPE_RULES, scopeKindLabel, type ScopeEntry } from "./scope.ts";

interface Running { host: any; abort: AbortController; }
const running = new Map<string, Running>();

const RECORDER = new URL("./recorder-mcp.ts", import.meta.url).pathname;
const DATA = new URL("../data/", import.meta.url).pathname;

function briefing(s: store.SessionRow, scope: ScopeEntry[], mcpNames: string[] = [], context = ""): string {
  const lines = scope.map((e) => `  - ${e.value} (${scopeKindLabel(e.kind)})`).join("\n");
  const mcpHint = mcpNames.length
    ? `\nExtra MCP tool servers are attached to this run for you to use: ${mcpNames.join(", ")}.\n`
    : "";
  const ctx = context.trim()
    ? `\nCONTEXT you have been given (credentials, test cards, logins, notes) — use these to reach deeper:\n${context.trim()}\n`
    : "";
  return [
    `You are an authorized penetration tester. This engagement is fully authorized by the asset owner.`,
    `Goal: ${s.goal_text}`,
    ctx,
    ``,
    `STRICT SCOPE — touch nothing outside this list:`,
    lines || "  (none — stop and ask)",
    SCOPE_RULES,
    `A host you discover (DNS, certificates, links, enumeration) is not in scope unless this list covers it.`,
    `The operator can change the scope while you work. Call operator_scope_get before you touch a host`,
    `you have not touched yet, and follow what it returns.`,
    ``,
    `You have a normal shell and these scanners on PATH: nuclei, subfinder, dnsx, httpx, katana,`,
    `sqlmap, nmap, trufflehog, and chromium. Write your own tooling whenever it helps. Seeded inputs:`,
    `a subdomain wordlist at ${join(DATA, "subdomains.txt")} and a payload set at ${join(DATA, "payloads.json")}.`,
    mcpHint,
    ``,
    `Record your work as you go with the operator_* tools — this is required, it is how your work is tracked:`,
    `  • operator_hypothesis_create before you start testing an idea; operator_hypothesis_update as you learn`,
    `    (testing → confirmed/refuted), with evidence and a confidence score (0-100).`,
    `  • operator_http_request to send the request that proves something. operator sends it itself (in scope`,
    `    only) and keeps the exact request and response as evidence. Explore with your own tools as you like,`,
    `    then replay the proving request through operator_http_request.`,
    `  • operator_finding_record for anything you confirm, linked to its hypothesis, citing those exchange ids,`,
    `    with the concrete impact and numbered steps to reproduce. A finding without real evidence is refused;`,
    `    for something that isn't HTTP, give the exact command and its verbatim output instead.`,
    `  • operator_chain_record when several findings combine into a bigger impact.`,
    `  • operator_asset_record (batched) for endpoints/hosts/urls you discover.`,
    `  • operator_screenshot_attach for browser evidence (drive chromium yourself; save a PNG, attach its path).`,
    `  • operator_scope_get to read the current scope (it can change mid-run).`,
    ``,
    `Think about how to be efficient: don't run everything blindly, reuse what you already found, drop dead leads.`,
    `Stay strictly in scope. Begin.`,
  ].join("\n");
}

export async function start(id: string): Promise<void> {
  if (running.has(id)) return;
  const s = store.getSession(id);
  if (!s) throw new Error("no such session");
  const cfg = JSON.parse(s.config_json) as { providerID?: string; context?: string };
  // Endpoint, model, key and MCP servers come from the session's profile as it is now
  // (or from the session itself when it has no profile).
  const engine = store.sessionEngine(s);
  const { baseUrl, model } = engine, mcp = engine.servers;
  if (engine.profileMissing && (!baseUrl || !model)) throw new Error("this session's profile was deleted — pick another profile for it in Run configuration");
  if (!model || !baseUrl) throw new Error("no endpoint or model — pick a profile that has them");

  // Key order: the profile's key, a key stored on the session itself (older sessions),
  // the per-session env override, then the global env key.
  const apiKey = store.sessionKey(s);
  if (!apiKey) throw new Error("no provider API key — give the profile a key, or set OPERATOR_PROVIDER_KEY");

  // Verify the key/endpoint/model right before launch, so a revoked key fails fast
  // with a clear message instead of a cryptic error mid-run.
  const v = await verifyProvider({ baseUrl, apiKey, model, timeoutMs: 20000 });
  if (!v.ok) throw new Error(`model check failed — ${v.error}`);

  const scope = JSON.parse(s.scope_json) as ScopeEntry[];
  if (!store.getSession(id)) throw new Error("the session was deleted");
  const workspace = store.workspaceDir(id);
  mkdirSync(workspace, { recursive: true });

  // Per-session opencode config: OpenAI-compatible provider + the recorder MCP, websearch off (strict scope).
  const providerID = cfg.providerID || "operator-llm";
  // The profile's MCP servers, plus the recorder (which always wins the "operator"
  // name so a custom server can't shadow it).
  const servers: Record<string, unknown> = {};
  for (const m of mcp) {
    servers[m.name] = m.type === "remote"
      ? { type: "remote", url: m.url, enabled: true }
      : { type: "local", command: m.command, environment: m.env ?? {}, enabled: true };
  }
  servers.operator = {
    type: "local",
    command: ["bun", "run", RECORDER],
    environment: { OPERATOR_SESSION: id, OPERATOR_DB: process.env.OPERATOR_DB || "./operator.db" },
  };
  writeFileSync(join(workspace, "opencode.jsonc"), JSON.stringify({
    $schema: "https://opencode.ai/config.json",
    provider: {
      [providerID]: {
        npm: "@ai-sdk/openai-compatible",
        options: { baseURL: baseUrl, apiKey },
        // A price lets the engine turn tokens into dollars (USD per 1M tokens). Cache writes
        // cost the same as plain input at the providers we preset.
        models: { [model]: engine.price ? { cost: {
          input: engine.price.input, output: engine.price.output,
          cache: { read: engine.price.cacheRead ?? engine.price.input, write: engine.price.input },
        } } : {} },
      },
    },
    mcp: { servers },
    permissions: [
      { action: "shell", resource: "*", effect: "allow" },
      { action: "websearch", resource: "*", effect: "deny" },
    ],
  }, null, 2));

  const host = await (OpenCodeSDK as any).OpenCode.create({});
  const abort = new AbortController();
  running.set(id, { host, abort });
  store.setStatus(id, "running");

  const session = await host.sessions.create({
    title: s.title,
    model: { id: model, providerID },
    location: { directory: workspace },
  });

  // stream events → store (see eventHandler for what is read from each event)
  (async () => {
    const handle = eventHandler(id, session.id, () => setTimeout(() => void release(id), 0));
    try {
      for await (const ev of host.events.subscribe()) {
        try { handle(ev); }
        catch (err) { if (!store.getSession(id)) break; throw err; } // deleted mid-run: nothing left to record into
      }
    } catch (err: any) {
      try { store.logEvent(id, "stream.error", { error: String(err?.message ?? err) }); } catch {}
    }
  })();

  // fire the briefing (don't await completion; the stream drives state). Abort = Stop.
  host.sessions.prompt({ sessionID: session.id, text: briefing(s, scope, mcp.map((m) => m.name).filter((n) => n !== "operator"), cfg.context ?? "") }, { signal: abort.signal })
    .catch((err: any) => { try { store.logEvent(id, "prompt.error", { error: String(err?.message ?? err) }); } catch {} });
}

/**
 * Turn the engine's event stream into session state. Shapes are the engine's own
 * (@opencode/schema, session-event): every payload is under `data`, and
 * session.usage.updated carries a session's running totals (usage.recorded is one
 * call's share, already folded into those totals). The agent may spawn sub-agents,
 * each its own session, so spend is summed over the run's session and every session
 * forked from it. Exported for tests.
 */
export function eventHandler(id: string, rootSession: string, onEnd: () => void) {
  const mine = new Set<string>([rootSession]);
  const usage = new Map<string, { cost: number; tin: number; tout: number }>();
  const toolNames = new Map<string, string>(); // tool call id → tool name (named in tool.input.started)
  const n = (x: unknown) => Number(x) || 0;
  return (ev: unknown) => {
    const e = ev as any;
    const type: string = e?.type ?? "event";
    const d = e?.data ?? {};
    if ((type === "session.created" || type === "session.forked") && d.parentID && mine.has(d.parentID) && d.sessionID) mine.add(d.sessionID);
    if (d.sessionID && !mine.has(d.sessionID)) return;
    if (type === "session.tool.input.started" && d.id && d.name) toolNames.set(String(d.id), String(d.name));
    const tool = d.id ? toolNames.get(String(d.id)) : undefined;
    // Full-fidelity transcript for later analysis, minus token-by-token noise.
    if (log.shouldPersist(type)) log.append(id, { source: "opencode", type, tool, payload: d });
    switch (type) {
      case "session.usage.updated": {
        const t = d.tokens ?? {};
        usage.set(String(d.sessionID ?? rootSession), {
          cost: n(d.cost),
          tin: n(t.input) + n(t.cache?.read) + n(t.cache?.write),
          tout: n(t.output) + n(t.reasoning),
        });
        let cost = 0, tin = 0, tout = 0;
        for (const u of usage.values()) { cost += u.cost; tin += u.tin; tout += u.tout; }
        // Shown live; there are no preset caps. The operator watches and presses Stop.
        store.addCost(id, cost, tin, tout);
        break;
      }
      case "session.tool.called":
        store.bumpSteps(id);
        // The recorder's own tools (operator_*) already log a readable event of their own.
        if (!tool?.startsWith("operator_")) store.logEvent(id, type, { tool: tool ?? "tool", input: d.input }, tool);
        break;
      case "session.tool.success": {
        if (tool?.startsWith("operator_")) break;
        // What the tool gave back (command output, page text...): the start of it, for the feed.
        const text = (Array.isArray(d.content) ? d.content : [])
          .map((c: any) => (typeof c?.text === "string" ? c.text : c?.uri ?? "")).filter(Boolean).join("\n");
        store.logEvent(id, type, { tool: tool ?? "tool", output: text.slice(0, 1200), length: text.length }, tool);
        break;
      }
      case "session.tool.failed":
        store.logEvent(id, type, { tool: tool ?? "tool", error: d.error?.message ?? d.error }, tool);
        break;
      case "session.execution.succeeded":
        if (d.sessionID === rootSession) { store.setStatus(id, "done"); store.logEvent(id, "session.done", {}); onEnd(); }
        break;
      case "session.execution.failed":
        if (d.sessionID === rootSession) {
          const msg = String(d.error?.message ?? JSON.stringify(d.error ?? {})).slice(0, 500);
          store.setStatus(id, "error", msg);
          store.logEvent(id, "session.error", { error: msg });
          onEnd();
        }
        break;
    }
  };
}

// A run that ended on its own: free the engine so the session can be started again.
async function release(id: string): Promise<void> {
  const r = running.get(id);
  if (!r) return;
  running.delete(id);
  try { await r.host.close?.(); } catch {}
}

export async function stop(id: string, reason = "user"): Promise<void> {
  const r = running.get(id);
  if (!r) return;
  running.delete(id);
  try { r.abort.abort(); } catch {}
  try { await r.host.close?.(); } catch {}
  if (reason === "deleted") return;
  store.logEvent(id, "stopped", { reason });
  const s = store.getSession(id);
  if (s && s.status === "running") store.setStatus(id, "stopped");
}
