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

interface Running { host: any; abort: AbortController; watchdog?: ReturnType<typeof setInterval>; }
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
    lines || "  (none — nothing is in scope: write a note saying so and finish)",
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
    `Before each tool call, write one short sentence on what you are about to do and why (e.g. "Checking whether`,
    `the order endpoint checks ownership by requesting another account's order"). The operator watches that line.`,
    `Nobody answers questions during the run. When something is unclear, decide for yourself within the scope,`,
    `note the assumption with operator_note_write, and carry on.`,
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
      // A question waits for an answer from someone at the keyboard; nobody is during a run.
      { action: "question", resource: "*", effect: "deny" },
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
  const quiet = (err: unknown) => { try { store.logEvent(id, "guard.error", { error: String((err as any)?.message ?? err) }); } catch {} };
  const handle = eventHandler(id, session.id, () => setTimeout(() => void release(id), 0), {
    reject: (sessionID, requestID, message) => host.permission.reply({ sessionID, requestID, decision: "reject", message }).catch(quiet),
    cancelForm: (sessionID, formID, message) => host.sessions.form.cancel({ sessionID, formID, message }).catch(quiet),
    steer: (sessionID, text) => host.sessions.prompt({ sessionID, text, delivery: "steer" }).catch(quiet),
  });
  // Nothing from the engine for a long while: say so in the feed (once per silence). The
  // engine gives up on a silent model stream by itself (15 min) and retries 4 times;
  // a shell command is waited on for at most 10 min before it moves to the background.
  const r = running.get(id);
  if (r) r.watchdog = setInterval(() => {
    const mins = Math.floor((Date.now() - handle.lastAt()) / 60000);
    if (mins >= QUIET_MIN && handle.quietNoted() !== handle.lastAt()) {
      handle.noteQuiet();
      try { store.logEvent(id, "guard.quiet", { minutes: mins }); } catch {}
    }
  }, 60000);
  (async () => {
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
export interface GuardActions {
  /** Answer a permission request with "no" and a reason. */
  reject(sessionID: string, requestID: string, message: string): unknown;
  /** Close a question the agent opened, with a reason. */
  cancelForm(sessionID: string, formID: string, message: string): unknown;
  /** Put a message in front of the agent at its next step, without stopping it. */
  steer(sessionID: string, text: string): unknown;
}
const NOBODY = "Nobody is watching this run to answer. Decide for yourself within the scope, note the assumption with operator_note_write, and carry on.";
export const REPEAT_AT = 3;      // the same call this many times (within the last REPEAT_WINDOW) → nudge
export const REPEAT_WINDOW = 30;
export const DRIFT_AT = 40;      // this many tool calls without recording anything → nudge
export const QUIET_MIN = 15;     // minutes without any engine event → note it in the feed

// Same input regardless of key order; a timeout change doesn't make it a different call.
function callKey(tool: string, input: unknown): string {
  const norm = (v: any): any => Array.isArray(v) ? v.map(norm)
    : v && typeof v === "object" ? Object.fromEntries(Object.keys(v).filter((k) => k !== "timeout").sort().map((k) => [k, norm(v[k])])) : v;
  return tool + " " + JSON.stringify(norm(input ?? {}));
}

export function eventHandler(id: string, rootSession: string, onEnd: () => void, act?: GuardActions) {
  const mine = new Set<string>([rootSession]);
  const usage = new Map<string, { cost: number; tin: number; tout: number }>();
  const toolNames = new Map<string, string>(); // tool call id → tool name (named in tool.input.started)
  const said = new Map<string, string>(); // session → what the agent wrote since its last tool call
  const recent: string[] = [];             // keys of the last REPEAT_WINDOW calls
  let sinceRecord = 0, lastAt = Date.now(), quietAt = 0;
  const n = (x: unknown) => Number(x) || 0;
  const handle = (ev: unknown) => {
    const e = ev as any;
    const type: string = e?.type ?? "event";
    const d = e?.data ?? {};
    if ((type === "session.created" || type === "session.forked") && d.parentID && mine.has(d.parentID) && d.sessionID) mine.add(d.sessionID);
    const sid: string | undefined = d.sessionID ?? d.form?.sessionID;
    if (sid && !mine.has(sid)) return;
    lastAt = Date.now();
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
      case "session.text.ended": {
        // What the agent says it's about to do. It goes on the next tool call's feed line.
        const text = String(d.text ?? "").trim();
        if (text) said.set(String(sid ?? rootSession), ((said.get(String(sid ?? rootSession)) ?? "") + "\n" + text).trim());
        break;
      }
      case "session.step.ended": {
        // A step that ended without a tool call: the words were a message (a summary, a conclusion).
        const text = said.get(String(sid ?? rootSession));
        if (text) { said.delete(String(sid ?? rootSession)); store.logEvent(id, "agent.said", { text: text.slice(0, 2000) }); }
        break;
      }
      case "session.tool.called": {
        store.bumpSteps(id);
        const intent = said.get(String(sid ?? rootSession));
        said.delete(String(sid ?? rootSession));
        // The recorder's own tools (operator_*) already log a readable event of their own.
        if (tool?.startsWith("operator_")) { sinceRecord = 0; break; }
        store.logEvent(id, type, { tool: tool ?? "tool", input: d.input, ...(intent ? { intent: intent.slice(0, 600) } : {}) }, tool);
        // Loop guard: the same call over and over, or a long stretch with nothing recorded.
        // The agent is nudged, not stopped; the operator sees it in the feed and decides.
        const key = callKey(tool ?? "tool", d.input);
        recent.push(key); if (recent.length > REPEAT_WINDOW) recent.shift();
        const times = recent.filter((k) => k === key).length;
        if (times >= REPEAT_AT && times % REPEAT_AT === 0) {
          const what = key.length > 160 ? key.slice(0, 160) + "…" : key;
          store.logEvent(id, "guard.repeat", { tool, times, call: what });
          act?.steer(String(sid ?? rootSession), `operator: you have now made this exact call ${times} times: ${what}. ` +
            `Repeating it won't change the answer. Use what it already returned, try a different approach, or move to another lead.`);
        }
        if (++sinceRecord >= DRIFT_AT && sinceRecord % DRIFT_AT === 0) {
          store.logEvent(id, "guard.drift", { calls: sinceRecord });
          act?.steer(String(sid ?? rootSession), `operator: ${sinceRecord} tool calls since you last recorded anything. Take stock: ` +
            `record what you have learned (operator_hypothesis_update, operator_note_write), drop leads that are going nowhere, ` +
            `and pick the most promising next step.`);
        }
        break;
      }
      // The engine can stop and wait for a person: a permission it has to ask about, or a
      // question the agent puts. Nobody is there during a run, so answer at once rather
      // than let the run hang.
      case "permission.asked": {
        const what = `${d.action ?? "an action"}${Array.isArray(d.resources) && d.resources.length ? ` on ${d.resources.slice(0, 3).join(", ")}` : ""}`;
        store.logEvent(id, "guard.permission", { action: d.action, resources: d.resources, message: d.message });
        act?.reject(String(sid ?? rootSession), String(d.id), `Not approved: ${what} needs approval and ${NOBODY.charAt(0).toLowerCase()}${NOBODY.slice(1)}`);
        break;
      }
      case "form.created": {
        const f = d.form ?? {};
        store.logEvent(id, "guard.question", { title: f.title, fields: (f.fields ?? []).map((x: any) => x.title ?? x.key) });
        act?.cancelForm(String(f.sessionID ?? rootSession), String(f.id), NOBODY);
        break;
      }
      case "session.retry.scheduled":
        store.logEvent(id, "model.retry", { attempt: d.attempt, error: d.error?.message ?? d.error?.type ?? "" });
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
        if (d.sessionID === rootSession) {
          const last = said.get(rootSession);
          if (last) { said.delete(rootSession); store.logEvent(id, "agent.said", { text: last.slice(0, 2000) }); }
          store.setStatus(id, "done"); store.logEvent(id, "session.done", {}); onEnd();
        }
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
  return Object.assign(handle, {
    lastAt: () => lastAt,
    quietNoted: () => quietAt,
    noteQuiet: () => { quietAt = lastAt; },
  });
}

// A run that ended on its own: free the engine so the session can be started again.
async function release(id: string): Promise<void> {
  const r = running.get(id);
  if (!r) return;
  running.delete(id);
  clearInterval(r.watchdog);
  try { await r.host.close?.(); } catch {}
}

export async function stop(id: string, reason = "user"): Promise<void> {
  const r = running.get(id);
  if (!r) return;
  running.delete(id);
  clearInterval(r.watchdog);
  try { r.abort.abort(); } catch {}
  try { await r.host.close?.(); } catch {}
  if (reason === "deleted") return;
  store.logEvent(id, "stopped", { reason });
  const s = store.getSession(id);
  if (s && s.status === "running") store.setStatus(id, "stopped");
}
