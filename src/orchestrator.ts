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
    `  • operator_finding_record for anything you confirm, linked to its hypothesis.`,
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
  const workspace = join(process.env.OPERATOR_WORK || "/tmp/operator", id);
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
        models: { [model]: {} },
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

  // stream events → store (defensive field reads; exact shapes confirmed on first live run)
  (async () => {
    try {
      for await (const ev of host.events.subscribe()) {
        const e = ev as any;
        if (e?.properties?.sessionID && e.properties.sessionID !== session.id) continue;
        const type: string = e?.type ?? "event";
        // Full-fidelity transcript for later analysis: the whole opencode stream (tool
        // commands + their I/O, finished reasoning/text, usage) minus token-by-token noise.
        if (log.shouldPersist(type)) {
          log.append(id, { source: "opencode", type, tool: e?.properties?.tool, payload: e?.properties ?? e });
        }
        if (type === "session.usage.updated" || type === "session.usage.recorded") {
          const cost = Number(e?.properties?.cost ?? e?.properties?.usage?.cost ?? s.cost_usd) || 0;
          const tin = Number(e?.properties?.tokens?.input ?? 0) || 0;
          const tout = Number(e?.properties?.tokens?.output ?? 0) || 0;
          // Spend is recorded and shown live in the UI; there are no preset caps.
          // The operator watches the running cost and presses Stop when they've seen enough.
          store.addCost(id, cost, tin, tout);
        } else if (type.startsWith("session.tool")) {
          store.bumpSteps(id);
          store.logEvent(id, type, e?.properties ?? {}, e?.properties?.tool);
        } else if (type === "session.idle") {
          store.setStatus(id, "done");
          store.logEvent(id, type, {});
        } else if (type === "session.execution.failed" || type === "session.error") {
          store.setStatus(id, "error", JSON.stringify(e?.properties ?? {}).slice(0, 500));
        }
      }
    } catch (err: any) {
      store.logEvent(id, "stream.error", { error: String(err?.message ?? err) });
    }
  })();

  // fire the briefing (don't await completion; the stream drives state). Abort = Stop.
  host.sessions.prompt({ sessionID: session.id, text: briefing(s, scope, mcp.map((m) => m.name).filter((n) => n !== "operator"), cfg.context ?? "") }, { signal: abort.signal })
    .catch((err: any) => store.logEvent(id, "prompt.error", { error: String(err?.message ?? err) }));
}

export async function stop(id: string, reason = "user"): Promise<void> {
  const r = running.get(id);
  if (!r) return;
  running.delete(id);
  try { r.abort.abort(); } catch {}
  try { await r.host.close?.(); } catch {}
  store.logEvent(id, "stopped", { reason });
  const s = store.getSession(id);
  if (s && s.status === "running") store.setStatus(id, "stopped");
}
