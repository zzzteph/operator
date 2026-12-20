/**
 * log — durable, append-only JSONL per session, for analysis after the fact.
 *
 * The events table drives the live UI; this is the record you keep. One file per
 * session under <data>/logs/<session>.jsonl, one JSON object per line:
 *   { ts, source, type, tool?, payload }
 * source is "operator" (recorder actions, status, scope edits) or "opencode" (the
 * agent's own stream: tool calls with their input/output, finished reasoning/text,
 * usage). Read it with jq, ship it anywhere, or pull it from /api/sessions/:id/log.jsonl.
 */
import { appendFileSync, mkdirSync, existsSync, readFileSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";

const MAX_LINE = Number(process.env.OPERATOR_LOG_MAX_BYTES || 65536); // cap one payload so a huge tool dump can't blow disk

function logDir(): string {
  if (process.env.OPERATOR_LOG_DIR) return process.env.OPERATOR_LOG_DIR;
  const db = process.env.OPERATOR_DB || "./operator.db";
  return join(dirname(db), "logs");
}
const ensured = new Set<string>();
export function logPath(sessionId: string): string {
  const dir = logDir();
  if (!ensured.has(dir)) { try { mkdirSync(dir, { recursive: true }); } catch {} ensured.add(dir); }
  return join(dir, `${sessionId.replace(/[^\w.-]/g, "_")}.jsonl`);
}

function capped(v: unknown): unknown {
  let s: string;
  try { s = JSON.stringify(v); } catch { s = String(v); }
  if (s.length <= MAX_LINE) return v;
  return { _truncated: true, _bytes: s.length, preview: s.slice(0, MAX_LINE) };
}

/** Append one record. Never throws — logging must not break a run. */
export function append(sessionId: string, rec: { source: string; type: string; tool?: string; payload?: unknown }) {
  try {
    const line = JSON.stringify({ ts: Date.now(), source: rec.source, type: rec.type, tool: rec.tool, payload: capped(rec.payload ?? {}) });
    appendFileSync(logPath(sessionId), line + "\n");
  } catch { /* ignore */ }
}

export function read(sessionId: string): string {
  const p = logPath(sessionId);
  return existsSync(p) ? readFileSync(p, "utf8") : "";
}

// High-frequency streaming events we don't persist (token-by-token noise); we keep the "ended" forms.
const SKIP = /\.(delta|streamed|first-token|input-delta)$/i;
export function shouldPersist(type: string): boolean { return !SKIP.test(type) && type !== "stream_event"; }

/** Delete a session's log file (the session itself was deleted). */
export function remove(sessionId: string) {
  try { rmSync(logPath(sessionId), { force: true }); } catch {}
}
