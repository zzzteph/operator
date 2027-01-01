/**
 * store — the operator's single source of truth (bun:sqlite). The orchestrator
 * writes sessions/events/cost; the recorder MCP writes hypotheses/findings/
 * chains/screenshots; the web server tails all of it to the UI. One file, WAL
 * mode, safe for the orchestrator process and the MCP child to share.
 */
import { Database } from "bun:sqlite";
import * as log from "./log.ts";
import { join } from "node:path";
import { parseScopeEntry, ipInCidr, type ScopeEntry } from "./scope.ts";
import { listPrice } from "./prices.ts";
import { RECON_KEYS, APP_KEYS, RECON_TARGET, pendingOf, derivePhase, scopeDomainsOf, scopeGapOf, baseDomain, AUTH_STATES, type PlanState, type AuthState } from "./plan.ts";
import { deriveIntents, rank as rankIntents } from "./frontier.ts";
import { crawlToMap } from "./spec.ts";
import { hostChainHints as computeChainHints, type ChainCluster } from "./chain.ts";
import { DEFAULT_SKILLS, matchSkills, resolveSkill, type Skill } from "./skills.ts";

export type SessionStatus = "configuring" | "running" | "stopped" | "done" | "error" | "killed";
export type HypothesisStatus = "proposed" | "testing" | "confirmed" | "refuted" | "abandoned";
export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface SessionRow {
  id: string;
  title: string;
  status: SessionStatus;
  goal_text: string;
  scope_json: string;            // ScopeEntry[]
  config_json: string;           // profileId, context; endpoint/model only as overrides or when there is no profile. Never the key
  cost_usd: number;
  tokens_in: number;
  tokens_out: number;
  steps: number;
  created_at: number;
  started_at: number | null;
  ended_at: number | null;
  error: string | null;
}

let db: Database | null = null;

export function open(path = process.env.OPERATOR_DB || "./operator.db"): Database {
  if (db) return db;
  db = new Database(path, { create: true });
  db.exec("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;");
  migrate(db);
  seedSkills(db);
  return db;
}

function migrate(d: Database) {
  d.exec(`
  CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY, title TEXT NOT NULL, status TEXT NOT NULL,
    goal_text TEXT NOT NULL, scope_json TEXT NOT NULL,
    config_json TEXT NOT NULL, cost_usd REAL NOT NULL DEFAULT 0,
    tokens_in INTEGER NOT NULL DEFAULT 0, tokens_out INTEGER NOT NULL DEFAULT 0,
    steps INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL,
    started_at INTEGER, ended_at INTEGER, error TEXT
  );
  CREATE TABLE IF NOT EXISTS hypotheses (
    id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    title TEXT NOT NULL, rationale TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'proposed', confidence INTEGER, evidence_json TEXT NOT NULL DEFAULT '[]',
    created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS profiles (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, model TEXT NOT NULL DEFAULT '',
    provider_id TEXT NOT NULL DEFAULT 'operator-llm', base_url TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
  );
  -- API keys and other per-ref secrets. A ref is a profile id or a session id. These
  -- never leave the server: no read endpoint returns a value, only whether one is set.
  CREATE TABLE IF NOT EXISTS secrets (
    ref TEXT PRIMARY KEY, value TEXT NOT NULL, created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    hypothesis_id TEXT, severity TEXT NOT NULL, detail TEXT NOT NULL,
    request TEXT, response TEXT, created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS chains (
    id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    hypothesis_ids_json TEXT NOT NULL DEFAULT '[]', steps_json TEXT NOT NULL DEFAULT '[]',
    impact TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS screenshots (
    id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    hypothesis_id TEXT, path TEXT NOT NULL, caption TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    kind TEXT NOT NULL, value TEXT NOT NULL, meta_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS exchanges (
    id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    method TEXT NOT NULL, url TEXT NOT NULL, status INTEGER, request TEXT NOT NULL, response TEXT NOT NULL,
    bytes INTEGER NOT NULL DEFAULT 0, duration_ms INTEGER NOT NULL DEFAULT 0, notes_json TEXT NOT NULL DEFAULT '[]',
    reproduce TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    ts INTEGER NOT NULL, type TEXT NOT NULL, tool TEXT, payload_json TEXT NOT NULL DEFAULT '{}'
  );
  CREATE INDEX IF NOT EXISTS idx_hyp_session ON hypotheses(session_id, status);
  CREATE INDEX IF NOT EXISTS idx_find_session ON findings(session_id, severity);
  CREATE INDEX IF NOT EXISTS idx_evt_session ON events(session_id, id);
  CREATE INDEX IF NOT EXISTS idx_ex_session ON exchanges(session_id, created_at);
  CREATE INDEX IF NOT EXISTS idx_asset_session ON assets(session_id, kind);
  CREATE UNIQUE INDEX IF NOT EXISTS idx_asset_uniq ON assets(session_id, kind, value);
  -- Login accounts. Passwords are argon2id hashes (Bun.password); the hash never leaves
  -- the server (no endpoint returns it). role is 'admin' or 'user'.
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, role TEXT NOT NULL DEFAULT 'user',
    password_hash TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
  );
  -- Cached public bug-bounty program directories (see bugbounty.ts). Not tied to any
  -- session: a shared catalogue the New-session picker reads and a daily job refreshes.
  CREATE TABLE IF NOT EXISTS bb_programs (
    platform TEXT NOT NULL, pid TEXT NOT NULL, name TEXT NOT NULL, url TEXT NOT NULL DEFAULT '',
    bounties INTEGER NOT NULL DEFAULT 0, max_payout REAL, fit_score REAL NOT NULL DEFAULT 0,
    fit_label TEXT NOT NULL DEFAULT 'low', web_assets INTEGER NOT NULL DEFAULT 0,
    total_assets INTEGER NOT NULL DEFAULT 0, scope_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (platform, pid)
  );
  CREATE TABLE IF NOT EXISTS bb_meta (
    platform TEXT PRIMARY KEY, fetched_at INTEGER NOT NULL, count INTEGER NOT NULL DEFAULT 0
  );
  -- Coverage ledger (see plan.ts). A target is one application/cluster the agent registers
  -- after recon; coverage records what it examined per risk class. Together they let the
  -- orchestrator derive the phase and refuse to end a run with uncovered checks.
  CREATE TABLE IF NOT EXISTS targets (
    id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'app', hosts_json TEXT NOT NULL DEFAULT '[]',
    tech TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
  );
  -- One cell per (session, target, risk class). target_id 'recon' is the virtual global
  -- recon target. outcome is clean | found | na; a recorded cell counts as covered whatever
  -- the outcome, so an absent finding is never read as "not tested".
  CREATE TABLE IF NOT EXISTS coverage (
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    target_id TEXT NOT NULL, class TEXT NOT NULL, outcome TEXT NOT NULL,
    evidence TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL,
    PRIMARY KEY (session_id, target_id, class)
  );
  CREATE INDEX IF NOT EXISTS idx_target_session ON targets(session_id, created_at);
  -- Per-host coverage: the HOST is the unit of depth, not the cluster. One row per
  -- (session, host, class) records that the cluster's check for that risk class was actually
  -- EXECUTED against that specific host (operator_battery across the cluster, or an individual
  -- deep-dive) — so a host discovered inside a range is held to the same per-class coverage as one
  -- submitted on its own: no testing one host and asserting its neighbours. anomaly=1 marks a host
  -- that answered differently from its cluster and needs individual attention.
  CREATE TABLE IF NOT EXISTS host_checks (
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    target_id TEXT NOT NULL, host TEXT NOT NULL, class TEXT NOT NULL,
    outcome TEXT NOT NULL, evidence TEXT NOT NULL DEFAULT '', anomaly INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (session_id, host, class)
  );
  CREATE INDEX IF NOT EXISTS idx_hostcheck_session ON host_checks(session_id, target_id);
  -- Intent frontier: the exploration graph (a planner/worker loop, adapted for the one
  -- agent). Each intent is a concrete uncovered direction to test — "IDOR on orders#1001", "SSRF
  -- in the webhook feature" — derived from the asset/app map (source 'planner') or discovered by
  -- the agent mid-run (source 'agent'). Status open|active|done|refuted. The agent pulls the top
  -- open intents with operator_next and burns them down, instead of spraying the surface. A
  -- coverage cell on (target,class) closes that class's open intents, so the frontier can't trap.
  CREATE TABLE IF NOT EXISTS intents (
    id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    target_id TEXT NOT NULL DEFAULT '', class TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL, rationale TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open', priority INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL DEFAULT 'planner', result TEXT NOT NULL DEFAULT '',
    scope TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
    UNIQUE(session_id, target_id, class, title)
  );
  CREATE INDEX IF NOT EXISTS idx_intent_session ON intents(session_id, status, priority);
  -- Skills: short, editable attack playbooks the agent loads for a matching stack (see skills.ts).
  -- Seeded from DEFAULT_SKILLS on first open, then user-editable. Not tied to a session.
  CREATE TABLE IF NOT EXISTS skills (
    id TEXT PRIMARY KEY, title TEXT NOT NULL, match_json TEXT NOT NULL DEFAULT '[]',
    classes_json TEXT NOT NULL DEFAULT '[]', summary TEXT NOT NULL DEFAULT '', body TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1, builtin INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL
  );
  -- Skill misses: a skill the agent asked for that didn't exist (a skill-gap backlog). The
  -- evidence-backed backlog of skills worth adding.
  CREATE TABLE IF NOT EXISTS skill_misses (
    id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, query TEXT NOT NULL, created_at INTEGER NOT NULL
  );
  `);
  // migrate older DBs that predate later columns
  try { d.exec("ALTER TABLE hypotheses ADD COLUMN confidence INTEGER"); } catch { /* already present */ }
  try { d.exec("ALTER TABLE profiles ADD COLUMN mcp_json TEXT NOT NULL DEFAULT '[]'"); } catch { /* already present */ }
  try { d.exec("ALTER TABLE profiles ADD COLUMN price_json TEXT NOT NULL DEFAULT '{}'"); } catch { /* already present */ }
  try { d.exec("ALTER TABLE profiles ADD COLUMN provider_type TEXT NOT NULL DEFAULT 'custom'"); } catch { /* already present */ }
  try { d.exec("ALTER TABLE profiles ADD COLUMN verified_at INTEGER"); } catch { /* already present */ }
  // Intents gained a scope (concrete endpoint/object direction vs. a generic class intent).
  try { d.exec("ALTER TABLE intents ADD COLUMN scope TEXT NOT NULL DEFAULT ''"); } catch { /* already present */ }
  // Findings carry their evidence: exchanges operator captured, or a command and its output.
  for (const col of ["exchange_ids_json TEXT NOT NULL DEFAULT '[]'", "impact TEXT", "reproduce TEXT", "command TEXT", "output TEXT", "retest TEXT",
                     // verify_json: the oracle verdict (verified/refuted/unverified) from replaying the proving request.
                     // dup_of: set by the correlation pass to the canonical finding this one duplicates.
                     "verify_json TEXT", "dup_of TEXT"]) {
    try { d.exec(`ALTER TABLE findings ADD COLUMN ${col}`); } catch { /* already present */ }
  }
  // A target is an application, not just a host cluster: track whether we got into it (auth_state) and
  // the functionality we mapped (features), the object types/ids to test for IDOR/BOLA (objects) and the
  // roles we know of. These are what make coverage mean "exercised the app", not "probed the host".
  for (const col of ["auth_state TEXT NOT NULL DEFAULT 'unknown'", "features_json TEXT NOT NULL DEFAULT '[]'", "objects_json TEXT NOT NULL DEFAULT '[]'", "roles_json TEXT NOT NULL DEFAULT '[]'"]) {
    try { d.exec(`ALTER TABLE targets ADD COLUMN ${col}`); } catch { /* already present */ }
  }
  // There used to be a session type (bug bounty / CTF). A session is now just a goal and
  // a scope, so the column goes; older databases drop it here.
  try { d.exec("ALTER TABLE sessions DROP COLUMN goal_kind"); } catch { /* already gone */ }
  try { d.exec("ALTER TABLE profiles DROP COLUMN goal_kind"); } catch { /* already gone */ }
  // A plain domain used to mean "and every subdomain". It now means that exact host;
  // subdomains need an explicit *.domain entry. Rewrite old entries to the new kind.
  const legacy = d.query(`SELECT id, scope_json FROM sessions WHERE scope_json LIKE '%"kind":"domain"%'`).all() as { id: string; scope_json: string }[];
  for (const r of legacy) {
    let entries: ScopeEntry[];
    try { entries = JSON.parse(r.scope_json); } catch { continue; }
    const next = entries.map((e) => e.kind === "domain" ? parseScopeEntry(e.value) ?? { kind: "host" as const, value: e.value } : e);
    d.query("UPDATE sessions SET scope_json = ? WHERE id = ?").run(JSON.stringify(next), r.id);
  }

  // One-time steps, numbered with SQLite's user_version.
  const version = (d.query("PRAGMA user_version").get() as { user_version: number }).user_version;
  if (version < 1) {
    // Sessions used to copy the profile's endpoint, model, key and MCP list when they were
    // created. They now read them from the profile at each start, so drop the copies that
    // still match the profile. A value that differs was a deliberate override and stays.
    const rows = d.query("SELECT id, config_json FROM sessions").all() as { id: string; config_json: string }[];
    for (const r of rows) {
      let cfg: Record<string, any>;
      try { cfg = JSON.parse(r.config_json || "{}"); } catch { continue; }
      const prof = cfg.profileId ? d.query("SELECT * FROM profiles WHERE id=?").get(cfg.profileId) as ProfileRow | null : null;
      if (!prof) continue; // no profile, or it's gone: the session keeps what it has
      if (cfg.baseUrl === prof.base_url) cfg.baseUrl = "";
      if (cfg.model === prof.model) cfg.model = "";
      delete cfg.mcp;
      d.query("UPDATE sessions SET config_json=? WHERE id=?").run(JSON.stringify(cfg), r.id);
      const own = d.query("SELECT value FROM secrets WHERE ref=?").get(r.id) as { value: string } | null;
      const theirs = d.query("SELECT value FROM secrets WHERE ref=?").get(prof.id) as { value: string } | null;
      if (own && theirs && own.value === theirs.value) d.query("DELETE FROM secrets WHERE ref=?").run(r.id);
    }
    d.exec("PRAGMA user_version = 1");
  }

  // Bootstrap the first account from the environment the first time the database has no
  // users. After that, accounts live in the users table and are managed under Users in the
  // UI; OPERATOR_USER / OPERATOR_PASSWORD are read only here, to seed that first admin.
  if ((d.query("SELECT COUNT(*) AS n FROM users").get() as { n: number }).n === 0) {
    const t = Date.now();
    const id = `usr_${t.toString(36)}${Math.random().toString(36).slice(2, 8)}`;
    d.query("INSERT INTO users (id,username,role,password_hash,created_at,updated_at) VALUES (?,?,?,?,?,?)")
      .run(id, (process.env.OPERATOR_USER || "admin").trim().toLowerCase(), "admin",
           Bun.password.hashSync(process.env.OPERATOR_PASSWORD || "admin"), t, t);
  }
}

// ---- secrets: server-only. value is never serialized to the browser. ----
export function setSecret(ref: string, value: string) {
  if (!value) return deleteSecret(ref);
  open().query(`INSERT INTO secrets (ref,value,created_at) VALUES (?,?,?)
                ON CONFLICT(ref) DO UPDATE SET value=excluded.value`).run(ref, value, now());
}
export function getSecret(ref: string): string | null {
  const r = open().query(`SELECT value FROM secrets WHERE ref=?`).get(ref) as { value: string } | null;
  return r?.value ?? null;
}
export function hasSecret(ref: string): boolean {
  return !!open().query(`SELECT 1 FROM secrets WHERE ref=?`).get(ref);
}
export function deleteSecret(ref: string) { open().query(`DELETE FROM secrets WHERE ref=?`).run(ref); }

const now = () => Date.now();
export const uid = (p: string) => `${p}_${now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;

// ---- users: login accounts with a role. Password hashes stay on the server. ----
export type UserRole = "admin" | "user";
export interface UserRow { id: string; username: string; role: UserRole; password_hash: string; created_at: number; updated_at: number; }
export interface UserPublic { id: string; username: string; role: UserRole; created_at: number; updated_at: number; }
export const userPublic = (u: UserRow): UserPublic => ({ id: u.id, username: u.username, role: u.role, created_at: u.created_at, updated_at: u.updated_at });
const normUser = (s: string) => (s ?? "").trim().toLowerCase();
const asRole = (r: unknown): UserRole => (r === "admin" ? "admin" : "user");
// A fixed hash to verify against when the user doesn't exist, so a wrong username and a
// wrong password cost the same time (no username enumeration via timing).
const DUMMY_HASH = Bun.password.hashSync("operator-dummy-password");

export function listUsers(): UserRow[] {
  return open().query("SELECT * FROM users ORDER BY (role='admin') DESC, username ASC").all() as UserRow[];
}
export function getUser(id: string): UserRow | null { return open().query("SELECT * FROM users WHERE id=?").get(id) as UserRow | null; }
export function getUserByName(username: string): UserRow | null { return open().query("SELECT * FROM users WHERE username=?").get(normUser(username)) as UserRow | null; }
export function countUsers(): number { return (open().query("SELECT COUNT(*) AS n FROM users").get() as { n: number }).n; }
/** Number of admins, optionally not counting one id (to answer "would this leave any admin?"). */
export function countAdmins(exceptId?: string): number {
  const q = `SELECT COUNT(*) AS n FROM users WHERE role='admin'${exceptId ? " AND id<>?" : ""}`;
  return (open().query(q).get(...(exceptId ? [exceptId] : [])) as { n: number }).n;
}
export function createUser(u: { username: string; password: string; role: UserRole }): UserRow {
  const id = uid("usr"), t = now();
  open().query("INSERT INTO users (id,username,role,password_hash,created_at,updated_at) VALUES (?,?,?,?,?,?)")
    .run(id, normUser(u.username), asRole(u.role), Bun.password.hashSync(u.password), t, t);
  return getUser(id)!;
}
export function setUserPassword(id: string, password: string) {
  open().query("UPDATE users SET password_hash=?, updated_at=? WHERE id=?").run(Bun.password.hashSync(password), now(), id);
}
export function setUserRole(id: string, role: UserRole) {
  open().query("UPDATE users SET role=?, updated_at=? WHERE id=?").run(asRole(role), now(), id);
}
export function deleteUser(id: string) { open().query("DELETE FROM users WHERE id=?").run(id); }
/** Return the user if the password matches, else null. Constant-ish time whether or not the user exists. */
export function verifyUserPassword(username: string, password: string): UserRow | null {
  const u = getUserByName(username);
  const ok = Bun.password.verifySync(password || "", u?.password_hash || DUMMY_HASH);
  return ok && u ? u : null;
}

// ---- sessions ----
export function createSession(s: {
  title: string; goalText: string;
  scopeJson: string; configJson: string;
}): string {
  const d = open();
  const id = uid("sess");
  d.query(`INSERT INTO sessions (id,title,status,goal_text,scope_json,config_json,created_at)
           VALUES (?,?,?,?,?,?,?)`)
    .run(id, s.title, "configuring", s.goalText, s.scopeJson, s.configJson, now());
  return id;
}
/** Remove a session and everything recorded for it: hypotheses, findings, paths,
 *  screenshots, endpoints and events go with it (ON DELETE CASCADE). */
export function deleteSession(id: string) {
  open().query(`DELETE FROM sessions WHERE id=?`).run(id);
  deleteSecret(id); // a key stored on the session itself (sessions from before 0.1.3)
}
/** The run's working directory: the engine config, files the agent writes, screenshots. */
export function workspaceDir(id: string): string {
  return join(process.env.OPERATOR_WORK || "/tmp/operator", id.replace(/[^\w-]/g, "_"));
}

export function setStatus(id: string, status: SessionStatus, error?: string) {
  const d = open();
  const started = status === "running" ? now() : null;
  const ended = ["stopped","done","error","killed"].includes(status) ? now() : null;
  d.query(`UPDATE sessions SET status=?,
            started_at=COALESCE(started_at,?), ended_at=COALESCE(?,ended_at), error=COALESCE(?,error)
           WHERE id=?`).run(status, started, ended, error ?? null, id);
}
export function setScope(id: string, scopeJson: string) {
  open().query(`UPDATE sessions SET scope_json=? WHERE id=?`).run(scopeJson, id);
}
export function addCost(id: string, usd: number, tokensIn: number, tokensOut: number) {
  open().query(`UPDATE sessions SET cost_usd=?, tokens_in=?, tokens_out=?, steps=steps+0 WHERE id=?`)
    .run(usd, tokensIn, tokensOut, id);
}
export function bumpSteps(id: string) {
  open().query(`UPDATE sessions SET steps=steps+1 WHERE id=?`).run(id);
}
export function getSession(id: string): SessionRow | null {
  return open().query(`SELECT * FROM sessions WHERE id=?`).get(id) as SessionRow | null;
}
export function listSessions(): SessionRow[] {
  return open().query(`SELECT * FROM sessions ORDER BY created_at DESC`).all() as SessionRow[];
}
/** Per-session roll-up for the sessions table: findings by severity, hypothesis and
 *  asset totals. Three grouped queries over indexed columns, whatever the row count. */
export interface SessionSummary { sev: Record<string, number>; hyp: number; confirmed: number; assets: number; }
export function sessionSummaries(): Record<string, SessionSummary> {
  const d = open();
  const out: Record<string, SessionSummary> = {};
  const get = (id: string) => (out[id] ??= { sev: {}, hyp: 0, confirmed: 0, assets: 0 });
  for (const r of d.query(`SELECT session_id s, severity k, COUNT(*) n FROM findings GROUP BY session_id, severity`).all() as any[])
    get(r.s).sev[r.k] = r.n;
  for (const r of d.query(`SELECT session_id s, COUNT(*) n, SUM(status='confirmed') c FROM hypotheses GROUP BY session_id`).all() as any[]) {
    get(r.s).hyp = r.n; get(r.s).confirmed = r.c ?? 0;
  }
  for (const r of d.query(`SELECT session_id s, COUNT(*) n FROM assets GROUP BY session_id`).all() as any[])
    get(r.s).assets = r.n;
  return out;
}

// ---- recorder writes (also callable by the MCP child) ----
export function createHypothesis(sessionId: string, title: string, rationale = "", confidence?: number): string {
  const id = uid("hyp");
  open().query(`INSERT INTO hypotheses (id,session_id,title,rationale,status,confidence,created_at,updated_at)
                VALUES (?,?,?,?,'proposed',?,?,?)`)
    .run(id, sessionId, title, rationale, confidence ?? null, now(), now());
  return id;
}
/** The agent's own hypotheses still sitting untested ('proposed'). The finish-gate uses these to
 *  keep a run from ending while leads it opened are unexamined; highest-confidence first. */
export function openProposed(sessionId: string): { count: number; titles: string[] } {
  const rows = open().query(
    `SELECT title FROM hypotheses WHERE session_id=? AND status='proposed' ORDER BY confidence DESC, created_at`,
  ).all(sessionId) as { title: string }[];
  return { count: rows.length, titles: rows.map((r) => r.title) };
}
export function updateHypothesis(id: string, status?: HypothesisStatus, evidence?: string, confidence?: number) {
  const d = open();
  const row = d.query(`SELECT evidence_json FROM hypotheses WHERE id=?`).get(id) as { evidence_json: string } | null;
  if (!row) throw new Error(`no hypothesis ${id}`);
  const ev = JSON.parse(row.evidence_json) as string[];
  if (evidence) ev.push(evidence);
  d.query(`UPDATE hypotheses SET status=COALESCE(?,status), confidence=COALESCE(?,confidence), evidence_json=?, updated_at=? WHERE id=?`)
    .run(status ?? null, confidence ?? null, JSON.stringify(ev), now(), id);
}

// ---- profiles: preconfigured provider/model + key + MCP, chosen when starting a session.
// The API key is stored as a secret (secrets table), never on the profile row, so it
// never reaches the browser. ----
export interface ProfileRow {
  id: string; name: string; model: string; provider_id: string; provider_type: string;
  base_url: string; mcp_json: string; verified_at: number | null; created_at: number;
  price_json: string; // {input, output, cacheRead}: USD per 1M tokens, for the spend meter; {} if not set
}

/** USD per 1M tokens. Without one, the engine counts tokens but can't put a dollar figure on them. */
export interface Price { input: number; output: number; cacheRead?: number; }
export function priceOf(p: ProfileRow): Price | null {
  try {
    const v = JSON.parse(p.price_json || "{}");
    return Number.isFinite(v.input) && Number.isFinite(v.output) ? v : null;
  } catch { return null; }
}
export function listProfiles(): ProfileRow[] {
  return open().query(`SELECT * FROM profiles ORDER BY name`).all() as ProfileRow[];
}
export function getProfile(id: string): ProfileRow | null {
  return open().query(`SELECT * FROM profiles WHERE id=?`).get(id) as ProfileRow | null;
}

export interface McpServer { name: string; type: "local" | "remote"; command?: string[]; url?: string; env?: Record<string, string>; }

/** What a session runs on. Never carries the key; see sessionKey for that. */
export interface EngineSetup {
  profile: { id: string; name: string } | null;
  profileMissing: boolean;        // it had a profile that has since been deleted
  baseUrl: string; model: string;
  overridden: { baseUrl: boolean; model: boolean }; // set on the session, not taken from the profile
  servers: McpServer[];
  price: Price | null;
  /** Where the price came from: set on the profile, or the built-in list price for the model. */
  priceSource: "profile" | "list" | null;
}

/** The profile's own price if it has one, else the list price for its endpoint and model. */
export function effectivePrice(p: ProfileRow): { price: Price | null; source: "profile" | "list" | null } {
  const own = priceOf(p);
  if (own) return { price: own, source: "profile" };
  const list = listPrice(p.base_url, p.model);
  return { price: list, source: list ? "list" : null };
}

function sessionCfg(s: SessionRow): { profileId?: string | null; baseUrl?: string; model?: string; mcp?: McpServer[] } {
  try { return JSON.parse(s.config_json || "{}"); } catch { return {}; }
}

/**
 * The endpoint, model and MCP servers a session runs with, resolved now. A session on a
 * profile takes them from the profile as it is today, so editing the profile changes
 * the session's next start; the session's own endpoint or model, if set, win. A session
 * without a profile (or whose profile was deleted) has only what it stored itself.
 */
export function sessionEngine(s: SessionRow): EngineSetup {
  const cfg = sessionCfg(s);
  const prof = cfg.profileId ? getProfile(cfg.profileId) : null;
  const own = { baseUrl: (cfg.baseUrl ?? "").trim(), model: (cfg.model ?? "").trim() };
  if (!prof) {
    const list = listPrice(own.baseUrl, own.model);
    return { profile: null, profileMissing: !!cfg.profileId, ...own,
             overridden: { baseUrl: false, model: false }, servers: cfg.mcp ?? [], price: list, priceSource: list ? "list" : null };
  }
  let servers: McpServer[] = [];
  try { servers = JSON.parse(prof.mcp_json || "[]"); } catch { /* bad row: no servers */ }
  const baseUrl = own.baseUrl || prof.base_url, model = own.model || prof.model;
  const ownPrice = own.model ? null : priceOf(prof); // a pinned model isn't the one the price was set for
  const list = ownPrice ? null : listPrice(baseUrl, model);
  return {
    profile: { id: prof.id, name: prof.name }, profileMissing: false,
    baseUrl, model,
    overridden: { baseUrl: !!own.baseUrl, model: !!own.model }, servers,
    price: ownPrice ?? list, priceSource: ownPrice ? "profile" : list ? "list" : null,
  };
}

/** The API key a session runs with. Server-side only: never send this to a browser. */
export function sessionKey(s: SessionRow): string {
  const cfg = sessionCfg(s);
  const prof = cfg.profileId ? getProfile(cfg.profileId) : null;
  return (prof && getSecret(prof.id)) || getSecret(s.id) // a key stored on the session itself (older sessions)
    || process.env[`OPERATOR_KEY_${s.id}`] || process.env.OPERATOR_PROVIDER_KEY || "";
}

/** Point a session at another profile. Its own endpoint/model overrides are dropped. */
export function setSessionProfile(s: SessionRow, profileId: string) {
  const cfg = sessionCfg(s) as Record<string, unknown>;
  cfg.profileId = profileId; cfg.baseUrl = ""; cfg.model = ""; delete cfg.mcp;
  open().query(`UPDATE sessions SET config_json=? WHERE id=?`).run(JSON.stringify(cfg), s.id);
  deleteSecret(s.id);
}

// ---- per-tool-result output cap (what the model keeps in context) ----
// opencode defaults to 2000 lines / 50 KB (~12k tokens) per bash/read/webfetch result, so a single
// scanner or crawl dump can dominate the window and ride along turn after turn. The global default
// below is a quarter of that (env-tunable); a session may override it from the UI. Full HTTP
// request/response evidence is kept separately by operator_http_request, so trimming the model's
// view never loses a finding's proof.
export const TOOL_OUTPUT_CEILING = { lines: 2000, bytes: 50 * 1024 }; // opencode's own hard ceiling
export const clampLines = (n: number): number => Math.min(Math.max(Math.round(n), 20), TOOL_OUTPUT_CEILING.lines);
export const clampBytes = (n: number): number => Math.min(Math.max(Math.round(n), 2048), TOOL_OUTPUT_CEILING.bytes);
export const TOOL_OUTPUT_LIMITS = {
  max_lines: clampLines(Number(process.env.OPERATOR_TOOL_MAX_LINES) || 200),
  max_bytes: clampBytes(Number(process.env.OPERATOR_TOOL_MAX_BYTES) || 12288),
};
interface ToolOutputOverride { maxLines?: number; maxBytes?: number }
/** The effective per-result cap for a session: its override where set, else the global default. */
export function resolveToolOutput(cfg?: { toolOutput?: ToolOutputOverride }): { max_lines: number; max_bytes: number } {
  const o = cfg?.toolOutput;
  return {
    max_lines: o?.maxLines ? clampLines(o.maxLines) : TOOL_OUTPUT_LIMITS.max_lines,
    max_bytes: o?.maxBytes ? clampBytes(o.maxBytes) : TOOL_OUTPUT_LIMITS.max_bytes,
  };
}
/** Set (or, with no values, clear) a session's tool-output override. */
export function setSessionToolOutput(s: SessionRow, override?: ToolOutputOverride): void {
  const cfg = sessionCfg(s) as Record<string, unknown>;
  const o: ToolOutputOverride = {};
  if (override?.maxLines) o.maxLines = clampLines(override.maxLines);
  if (override?.maxBytes) o.maxBytes = clampBytes(override.maxBytes);
  if (o.maxLines || o.maxBytes) cfg.toolOutput = o; else delete cfg.toolOutput;
  open().query(`UPDATE sessions SET config_json=? WHERE id=?`).run(JSON.stringify(cfg), s.id);
}

/** How many sessions use each profile. */
export function profileUsage(): Record<string, number> {
  const rows = open().query(`SELECT json_extract(config_json, '$.profileId') AS pid, COUNT(*) AS n
                             FROM sessions WHERE pid IS NOT NULL GROUP BY pid`).all() as { pid: string; n: number }[];
  return Object.fromEntries(rows.map((r) => [r.pid, r.n]));
}
export function createProfile(p: {
  name: string; model: string; providerID?: string; providerType?: string; baseUrl: string;
  mcp?: unknown; apiKey?: string; verifiedAt?: number | null; price?: Price | null;
}): string {
  const id = uid("prof");
  open().query(`INSERT INTO profiles (id,name,model,provider_id,provider_type,base_url,mcp_json,verified_at,created_at,price_json)
                VALUES (?,?,?,?,?,?,?,?,?,?)`)
    .run(id, p.name, p.model, p.providerID ?? "operator-llm", p.providerType ?? "custom", p.baseUrl,
         JSON.stringify(p.mcp ?? []), p.verifiedAt ?? null, now(), JSON.stringify(p.price ?? {}));
  if (p.apiKey) setSecret(id, p.apiKey);
  return id;
}
export function updateProfile(id: string, p: {
  name: string; model: string; providerType: string; baseUrl: string; mcp: unknown; verifiedAt: number | null; price: Price | null;
}) {
  open().query(`UPDATE profiles SET name=?, model=?, provider_type=?, base_url=?, mcp_json=?, verified_at=?, price_json=? WHERE id=?`)
    .run(p.name, p.model, p.providerType, p.baseUrl, JSON.stringify(p.mcp ?? []), p.verifiedAt, JSON.stringify(p.price ?? {}), id);
}
export function deleteProfile(id: string) {
  open().query(`DELETE FROM profiles WHERE id=?`).run(id);
  deleteSecret(id);
}
export function recordFinding(f: {
  sessionId: string; hypothesisId?: string; severity: Severity; detail: string; request?: string; response?: string;
  exchangeIds?: string[]; impact?: string; reproduce?: string; command?: string; output?: string;
}): string {
  const id = uid("find");
  open().query(`INSERT INTO findings (id,session_id,hypothesis_id,severity,detail,request,response,exchange_ids_json,impact,reproduce,command,output,created_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(id, f.sessionId, f.hypothesisId ?? null, f.severity, f.detail, f.request ?? null, f.response ?? null,
         JSON.stringify(f.exchangeIds ?? []), f.impact ?? null, f.reproduce ?? null, f.command ?? null, f.output ?? null, now());
  return id;
}
/** Record the result of re-running a finding's proving exchange (reproduced / not / skipped). */
export function setFindingRetest(id: string, result: string): void {
  open().query(`UPDATE findings SET retest=? WHERE id=?`).run(result, id);
}
/** Store the oracle verdict (verified/refuted/unverified) from the verification replay. */
export function setFindingVerify(id: string, v: { status: string; oracle: string; detail: string; replayedStatus: number | null; at: number }): void {
  open().query(`UPDATE findings SET verify_json=?, retest=? WHERE id=?`)
    .run(JSON.stringify(v), `${v.status}: ${v.detail}`.slice(0, 300), id);
}

// ---- correlation: collapse findings that describe the same bug on the same endpoint+class ----
const CLASS_WORDS: [RegExp, string][] = [
  [/sql\s*inj|union[- ]?based|sqli/i, "sqli"], [/nosql|mongo|\$where|\$ne\b/i, "nosql"],
  [/\bssti|template injection|nunjucks|jinja|freemarker|\bejs\b|pug\b/i, "ssti"],
  [/\bxss|cross[- ]site script|dom[- ]?based|reflected script/i, "xss"],
  [/command inj|\brce\b|remote code|arbitrary command|code injection|eval\(|deserial/i, "rce"],
  [/\bssrf|server[- ]side request/i, "ssrf"], [/\bxxe|xml external/i, "xxe"],
  [/\bidor\b|\bbola\b|object[- ]level|ownership|access another|other users?'/i, "idor"],
  [/\bbfla\b|function[- ]level|privilege escalat|become (an )?admin|role/i, "privesc"],
  [/\bjwt\b|hs256|alg[: ]*none|token forg|signing secret/i, "jwt"],
  [/path travers|directory travers|\.\.\/|arbitrary file read|lfi\b/i, "traversal"],
  [/mass[- ]assign|overposting/i, "mass-assign"], [/open redirect/i, "redirect"],
  [/\bcors\b/i, "cors"], [/secret|api[- ]?key|credential|hardcoded|exposed .*\.(db|sql|git)/i, "disclosure"],
  [/unrestricted .*upload|file upload/i, "upload"], [/business logic|price|refund|race|toctou/i, "logic"],
  [/password reset|reset[- ]?poison/i, "reset"],
];
function classOf(text: string): string {
  for (const [re, w] of CLASS_WORDS) if (re.test(text)) return w;
  return "other";
}
const ENDPOINT_IN_TEXT = /\b(GET|POST|PUT|PATCH|DELETE|GRAPHQL|OPTIONS|HEAD)\s+(\/[^\s"'`),;]*|query \w+|mutation \w+)/i;
function endpointOf(text: string): string {
  const m = ENDPOINT_IN_TEXT.exec(text || "");
  if (!m) return "";
  // normalise numeric / uuid path segments so /orders/8 and /orders/9 share a signature
  const path = (m[2] || "").replace(/\/\d+/g, "/:id").replace(/\/[0-9a-f-]{16,}/gi, "/:id");
  return `${m[1]!.toUpperCase()} ${path}`;
}
/** Signature used to merge duplicate findings: class + normalised endpoint. Empty endpoint → no merge. */
export function findingSignature(f: { detail?: string | null; reproduce?: string | null }): string {
  const text = `${f.detail ?? ""} ${f.reproduce ?? ""}`;
  const ep = endpointOf(text);
  return ep ? `${classOf(text)}|${ep}` : "";
}
const SEV_ORDER: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
/** Mark findings that share a (class+endpoint) signature as duplicates of one canonical finding
 *  (highest severity, then earliest). Idempotent. Returns the number of unique findings left. */
export function correlateFindings(sessionId: string): { unique: number; merged: number } {
  const d = open();
  const rows = d.query(`SELECT id, severity, detail, reproduce, created_at FROM findings WHERE session_id=?`).all(sessionId) as
    { id: string; severity: string; detail: string; reproduce: string | null; created_at: number }[];
  const groups = new Map<string, typeof rows>();
  for (const r of rows) {
    const sig = findingSignature(r);
    if (!sig) continue;
    (groups.get(sig) ?? groups.set(sig, []).get(sig)!).push(r);
  }
  let merged = 0;
  const tx = d.transaction(() => {
    for (const g of groups.values()) {
      if (g.length < 2) { if (g[0]) d.query(`UPDATE findings SET dup_of=NULL WHERE id=?`).run(g[0].id); continue; }
      const canon = [...g].sort((a, b) => (SEV_ORDER[b.severity] ?? 0) - (SEV_ORDER[a.severity] ?? 0) || a.created_at - b.created_at)[0]!;
      for (const r of g) {
        if (r.id === canon.id) d.query(`UPDATE findings SET dup_of=NULL WHERE id=?`).run(r.id);
        else { d.query(`UPDATE findings SET dup_of=? WHERE id=?`).run(canon.id, r.id); merged++; }
      }
    }
  });
  tx();
  const unique = (d.query(`SELECT COUNT(*) n FROM findings WHERE session_id=? AND dup_of IS NULL`).get(sessionId) as { n: number }).n;
  return { unique, merged };
}
/** One finding row by id (for the verify-an-existing-finding tool). */
export function getFindingRow(id: string): Record<string, any> | null {
  return (open().query(`SELECT * FROM findings WHERE id=?`).get(id) as any) ?? null;
}
/** Findings that have never been through the oracle (status 'unverified' or no verdict yet),
 *  for the finish-gate's verify nudge. Excludes duplicates and already-refuted ones. */
export function openUnverified(sessionId: string): { count: number; items: { id: string; detail: string }[] } {
  const rows = open().query(`SELECT id, detail, verify_json FROM findings WHERE session_id=? AND dup_of IS NULL`).all(sessionId) as
    { id: string; detail: string; verify_json: string | null }[];
  const items = rows
    .filter((r) => { let s = "unverified"; try { if (r.verify_json) s = JSON.parse(r.verify_json).status; } catch { /* keep */ } return s === "unverified"; })
    .map((r) => ({ id: r.id, detail: (r.detail || "").split("\n")[0].slice(0, 80) }));
  return { count: items.length, items: items.slice(0, 8) };
}
/** Verification roll-up for the session: how many findings are verified / refuted / unverified. */
export function verifyStats(sessionId: string): { verified: number; refuted: number; unverified: number; total: number } {
  const d = open();
  const rows = d.query(`SELECT verify_json FROM findings WHERE session_id=? AND dup_of IS NULL`).all(sessionId) as { verify_json: string | null }[];
  let verified = 0, refuted = 0, unverified = 0;
  for (const r of rows) {
    let s = "unverified";
    if (r.verify_json) { try { s = JSON.parse(r.verify_json).status || "unverified"; } catch { /* keep */ } }
    if (s === "verified") verified++; else if (s === "refuted") refuted++; else unverified++;
  }
  return { verified, refuted, unverified, total: rows.length };
}

export interface ExchangeRow {
  id: string; session_id: string; method: string; url: string; status: number | null; request: string; response: string;
  bytes: number; duration_ms: number; notes_json: string; reproduce: string; created_at: number;
}
/** An HTTP request operator sent itself, with the exact request text and the response. */
export function recordExchange(x: {
  sessionId: string; method: string; url: string; status: number | null; request: string; response: string;
  bytes: number; durationMs: number; notes: string[]; reproduce: string;
}): string {
  const id = uid("ex");
  open().query(`INSERT INTO exchanges (id,session_id,method,url,status,request,response,bytes,duration_ms,notes_json,reproduce,created_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(id, x.sessionId, x.method, x.url, x.status, x.request, x.response, x.bytes, x.durationMs, JSON.stringify(x.notes), x.reproduce, now());
  return id;
}
/** Exchanges of this session with these ids, in the order asked; unknown ids are skipped. */
export function getExchanges(sessionId: string, ids: string[]): ExchangeRow[] {
  const q = open().query(`SELECT * FROM exchanges WHERE session_id=? AND id=?`);
  return ids.map((id) => q.get(sessionId, id) as ExchangeRow | null).filter((x): x is ExchangeRow => !!x);
}
export function recordChain(c: { sessionId: string; hypothesisIds: string[]; steps: string[]; impact: string; }): string {
  const id = uid("chain");
  open().query(`INSERT INTO chains (id,session_id,hypothesis_ids_json,steps_json,impact,created_at)
                VALUES (?,?,?,?,?,?)`)
    .run(id, c.sessionId, JSON.stringify(c.hypothesisIds), JSON.stringify(c.steps), c.impact, now());
  return id;
}
export function attachScreenshot(s: { sessionId: string; hypothesisId?: string; path: string; caption?: string; }): string {
  const id = uid("shot");
  open().query(`INSERT INTO screenshots (id,session_id,hypothesis_id,path,caption,created_at)
                VALUES (?,?,?,?,?,?)`).run(id, s.sessionId, s.hypothesisId ?? null, s.path, s.caption ?? "", now());
  return id;
}
export function logEvent(sessionId: string, type: string, payload: unknown, tool?: string) {
  open().query(`INSERT INTO events (session_id,ts,type,tool,payload_json) VALUES (?,?,?,?,?)`)
    .run(sessionId, now(), type, tool ?? null, JSON.stringify(payload ?? {}));
  log.append(sessionId, { source: "operator", type, tool, payload }); // durable copy for later analysis
}

/** Batch-insert discovered assets (endpoints/hosts/urls/params), deduped. Built for 10k+ at once. */
export function recordAssets(sessionId: string, items: { kind: string; value: string; meta?: unknown }[]): number {
  const d = open();
  const stmt = d.query(`INSERT OR IGNORE INTO assets (id,session_id,kind,value,meta_json,created_at)
                        VALUES (?,?,?,?,?,?)`);
  const tx = d.transaction((rows: typeof items) => {
    let n = 0;
    for (const r of rows) { stmt.run(uid("ast"), sessionId, r.kind, r.value, JSON.stringify(r.meta ?? {}), now()); n++; }
    return n;
  });
  return tx(items);
}

/** Like recordAssets, but on a duplicate (session,kind,value) it MERGES the new meta over the
 *  existing one (json_patch: new keys win, old keys kept) instead of ignoring the row. Recon
 *  enumeration records a host with little or no meta; a later sweep re-records the same host with
 *  live/status/title/tech — with plain INSERT OR IGNORE that enrichment was silently dropped, so the
 *  asset graph showed bare hostnames for thousands of hosts operator had actually probed. This path
 *  lets the sweep's per-host triage land on the host that enumeration already put in the graph. */
export function recordAssetsMerge(sessionId: string, items: { kind: string; value: string; meta?: unknown }[]): number {
  const d = open();
  const stmt = d.query(`INSERT INTO assets (id,session_id,kind,value,meta_json,created_at)
                        VALUES (?,?,?,?,?,?)
                        ON CONFLICT(session_id,kind,value) DO UPDATE SET
                          meta_json = json_patch(COALESCE(NULLIF(meta_json,''),'{}'), excluded.meta_json)`);
  const tx = d.transaction((rows: typeof items) => {
    let n = 0;
    for (const r of rows) { stmt.run(uid("ast"), sessionId, r.kind, r.value, JSON.stringify(r.meta ?? {}), now()); n++; }
    return n;
  });
  return tx(items);
}

// ---- scale-ready filtered + paginated reads (server-side; the UI never holds 10k rows) ----
export interface PageQuery { q?: string; status?: string; severity?: string; kind?: string; limit?: number; offset?: number; sort?: string; dir?: string; }

// Sorting is whitelisted per table: the client sends a sort KEY, which we map to
// a fixed SQL expression here — a raw column name from the request never reaches
// the query. dir is clamped to ASC/DESC. Each key carries its own default
// direction so "most useful first" is the natural order (confidence high→low,
// severity critical→info) before the user touches anything.
type SortDef = Record<string, { expr: string; dir: "ASC" | "DESC" }>;
const SEV_RANK = "CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 WHEN 'info' THEN 1 ELSE 0 END";
const STATUS_RANK = "CASE status WHEN 'confirmed' THEN 4 WHEN 'testing' THEN 3 WHEN 'proposed' THEN 2 WHEN 'refuted' THEN 1 WHEN 'abandoned' THEN 0 ELSE -1 END";

function orderBy(sorts: SortDef, defKey: string, pq: PageQuery): string {
  const key = pq.sort && sorts[pq.sort] ? pq.sort : defKey;
  const s = sorts[key]!;
  const dir = String(pq.dir ?? s.dir).toUpperCase() === "ASC" ? "ASC" : "DESC";
  const tie = key === "created" ? "" : ", created_at DESC"; // stable, predictable paging
  return `${s.expr} ${dir}${tie}`;
}

function paginate(baseSql: string, where: string[], params: unknown[], pq: PageQuery, order: string) {
  const d = open();
  const limit = Math.min(Math.max(pq.limit ?? 50, 1), 500);
  const offset = Math.max(pq.offset ?? 0, 0);
  const whereSql = where.length ? " WHERE " + where.join(" AND ") : "";
  const total = (d.query(`SELECT COUNT(*) n FROM (${baseSql}${whereSql})`).get(...params) as { n: number }).n;
  const rows = d.query(`${baseSql}${whereSql} ORDER BY ${order} LIMIT ? OFFSET ?`)
    .all(...params, limit, offset);
  return { total, limit, offset, rows, sort: pq.sort, dir: pq.dir };
}

const HYP_SORTS: SortDef = {
  confidence: { expr: "confidence", dir: "DESC" }, // NULLs sort last on DESC — unscored hypotheses fall to the bottom
  status: { expr: STATUS_RANK, dir: "DESC" },
  title: { expr: "title COLLATE NOCASE", dir: "ASC" },
  updated: { expr: "updated_at", dir: "DESC" },
  created: { expr: "created_at", dir: "DESC" },
};
export function queryHypotheses(sessionId: string, pq: PageQuery) {
  const where = ["session_id = ?"]; const p: unknown[] = [sessionId];
  if (pq.status) { where.push("status = ?"); p.push(pq.status); }
  if (pq.q) { where.push("(title LIKE ? OR rationale LIKE ?)"); p.push(`%${pq.q}%`, `%${pq.q}%`); }
  return paginate("SELECT * FROM hypotheses", where, p, pq, orderBy(HYP_SORTS, "confidence", pq));
}
const FIND_SORTS: SortDef = {
  severity: { expr: SEV_RANK, dir: "DESC" },
  detail: { expr: "detail COLLATE NOCASE", dir: "ASC" },
  created: { expr: "created_at", dir: "DESC" },
};
export function queryFindings(sessionId: string, pq: PageQuery) {
  const where = ["session_id = ?"]; const p: unknown[] = [sessionId];
  if (pq.severity) { where.push("severity = ?"); p.push(pq.severity); }
  if (pq.q) { where.push("detail LIKE ?"); p.push(`%${pq.q}%`); }
  const base = "SELECT findings.*, (SELECT title FROM hypotheses h WHERE h.id = findings.hypothesis_id) AS hypothesis_title FROM findings";
  return paginate(base, where, p, pq, orderBy(FIND_SORTS, "severity", pq));
}
const ASSET_SORTS: SortDef = {
  value: { expr: "value COLLATE NOCASE", dir: "ASC" },
  kind: { expr: "kind COLLATE NOCASE", dir: "ASC" },
  created: { expr: "created_at", dir: "DESC" },
};
export function queryAssets(sessionId: string, pq: PageQuery) {
  const where = ["session_id = ?"]; const p: unknown[] = [sessionId];
  if (pq.kind) { where.push("kind = ?"); p.push(pq.kind); }
  if (pq.q) { where.push("value LIKE ?"); p.push(`%${pq.q}%`); }
  return paginate("SELECT * FROM assets", where, p, pq, orderBy(ASSET_SORTS, "created", pq));
}

// ---- bug-bounty program cache ----
export interface BBProgramRow {
  pid: string; name: string; url: string; bounties: number; max_payout: number | null;
  fit_score: number; fit_label: string; web_assets: number; total_assets: number; scope_json: string;
}
/** Replace a platform's whole cached program set in one transaction, and stamp bb_meta. */
export function replaceBBPrograms(platform: string, rows: BBProgramRow[]) {
  const d = open();
  const tx = d.transaction((rs: BBProgramRow[]) => {
    d.query("DELETE FROM bb_programs WHERE platform=?").run(platform);
    const ins = d.query(`INSERT INTO bb_programs
      (platform,pid,name,url,bounties,max_payout,fit_score,fit_label,web_assets,total_assets,scope_json)
      VALUES (?,?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT(platform,pid) DO UPDATE SET name=excluded.name, url=excluded.url, bounties=excluded.bounties,
        max_payout=excluded.max_payout, fit_score=excluded.fit_score, fit_label=excluded.fit_label,
        web_assets=excluded.web_assets, total_assets=excluded.total_assets, scope_json=excluded.scope_json`);
    for (const r of rs) ins.run(platform, r.pid, r.name, r.url, r.bounties, r.max_payout,
      r.fit_score, r.fit_label, r.web_assets, r.total_assets, r.scope_json);
    d.query(`INSERT INTO bb_meta (platform,fetched_at,count) VALUES (?,?,?)
      ON CONFLICT(platform) DO UPDATE SET fetched_at=excluded.fetched_at, count=excluded.count`)
      .run(platform, Date.now(), rs.length);
  });
  tx(rows);
}
export function bbMeta(): { platform: string; fetched_at: number; count: number }[] {
  return open().query("SELECT platform, fetched_at, count FROM bb_meta").all() as any;
}
const BB_COLS = "platform,pid,name,url,bounties,max_payout,fit_score,fit_label,web_assets,total_assets";
export function queryBBPrograms(platform: string, pq: PageQuery) {
  const d = open();
  const where = ["platform = ?"]; const p: unknown[] = [platform];
  if (pq.q) { where.push("name LIKE ?"); p.push(`%${pq.q}%`); }
  if (pq.kind === "bounty") where.push("bounties = 1");
  const whereSql = " WHERE " + where.join(" AND ");
  const limit = Math.min(Math.max(pq.limit ?? 50, 1), 200);
  const offset = Math.max(pq.offset ?? 0, 0);
  const total = (d.query(`SELECT COUNT(*) n FROM bb_programs${whereSql}`).get(...p) as { n: number }).n;
  const rows = d.query(`SELECT ${BB_COLS} FROM bb_programs${whereSql}
    ORDER BY fit_score DESC, web_assets DESC, name COLLATE NOCASE ASC LIMIT ? OFFSET ?`).all(...p, limit, offset);
  return { total, limit, offset, rows };
}
export function getBBProgram(platform: string, pid: string) {
  const r = open().query(`SELECT * FROM bb_programs WHERE platform=? AND pid=?`).get(platform, pid) as any;
  if (!r) return null;
  let scope: any = {}; try { scope = JSON.parse(r.scope_json || "{}"); } catch { /* keep {} */ }
  const { scope_json, ...rest } = r;
  return { ...rest, inScope: scope.inScope ?? [], outOfScope: scope.outOfScope ?? [], rules: scope.rules ?? "", truncated: scope.truncated ?? 0 };
}

/** Facet counts for the session — drives the filter chips and the board column badges. */
export function counts(sessionId: string) {
  const d = open();
  const grp = (sql: string) =>
    Object.fromEntries((d.query(sql).all(sessionId) as { k: string; n: number }[]).map((r) => [r.k, r.n]));
  const one = (sql: string) => (d.query(sql).get(sessionId) as { n: number }).n;
  return {
    hypothesesByStatus: grp(`SELECT status k, COUNT(*) n FROM hypotheses WHERE session_id=? GROUP BY status`),
    findingsBySeverity: grp(`SELECT severity k, COUNT(*) n FROM findings WHERE session_id=? GROUP BY severity`),
    assetsByKind: grp(`SELECT kind k, COUNT(*) n FROM assets WHERE session_id=? GROUP BY kind`),
    hypotheses: one(`SELECT COUNT(*) n FROM hypotheses WHERE session_id=?`),
    findings: one(`SELECT COUNT(*) n FROM findings WHERE session_id=?`),
    uniqueFindings: one(`SELECT COUNT(*) n FROM findings WHERE session_id=? AND dup_of IS NULL`),
    verify: verifyStats(sessionId),
    assets: one(`SELECT COUNT(*) n FROM assets WHERE session_id=?`),
    chains: one(`SELECT COUNT(*) n FROM chains WHERE session_id=?`),
    screenshots: one(`SELECT COUNT(*) n FROM screenshots WHERE session_id=?`),
    targets: one(`SELECT COUNT(*) n FROM targets WHERE session_id=?`),
  };
}

// ---- reads for the UI ----
export function boardOf(sessionId: string) {
  const d = open();
  return {
    session: getSession(sessionId),
    hypotheses: d.query(`SELECT * FROM hypotheses WHERE session_id=? ORDER BY created_at`).all(sessionId),
    findings: d.query(`SELECT * FROM findings WHERE session_id=? ORDER BY created_at`).all(sessionId),
    chains: d.query(`SELECT * FROM chains WHERE session_id=? ORDER BY created_at`).all(sessionId),
    screenshots: d.query(`SELECT * FROM screenshots WHERE session_id=? ORDER BY created_at`).all(sessionId),
  };
}
/** Highest event id for a session (0 if none) — lets the live stream notice new activity cheaply. */
/** Minutes of silence if the session's latest event is the watchdog's "quiet" note, else 0. */
export function quietMinutes(sessionId: string, lastEventId: number): number {
  if (!lastEventId) return 0;
  const r = open().query(`SELECT type, payload_json FROM events WHERE id=? AND session_id=?`).get(lastEventId, sessionId) as { type: string; payload_json: string } | null;
  if (r?.type !== "guard.quiet") return 0;
  try { return Number(JSON.parse(r.payload_json).minutes) || 0; } catch { return 0; }
}
// What the recorder writes when the agent records its work (any way it calls the recorder).
const RECORD_TYPES = ["hypothesis.create", "hypothesis.update", "finding.record", "chain.record", "asset.record", "note", "screenshot.attach", "http.exchange"];
/** Id of the newest event the agent recorded through the recorder, 0 if none. */
export function lastRecordId(sessionId: string): number {
  return ((open().query(`SELECT MAX(id) n FROM events WHERE session_id=? AND type IN (${RECORD_TYPES.map(() => "?").join(",")})`)
    .get(sessionId, ...RECORD_TYPES) as { n: number | null }).n) ?? 0;
}
/** The background jobs the agent is waiting on, when that is the latest thing in the run. */
export function waitingOn(sessionId: string, lastEventId: number): string[] {
  if (!lastEventId) return [];
  const r = open().query(`SELECT type, payload_json FROM events WHERE id=? AND session_id=?`).get(lastEventId, sessionId) as { type: string; payload_json: string } | null;
  if (r?.type !== "run.waiting" && r?.type !== "guard.quiet") return [];
  try { const j = JSON.parse(r.payload_json).jobs; return Array.isArray(j) ? j.map(String) : []; } catch { return []; }
}
export function lastEventId(sessionId: string): number {
  return ((open().query(`SELECT MAX(id) n FROM events WHERE session_id=?`).get(sessionId) as { n: number | null }).n) ?? 0;
}
/** The newest n events, oldest first — the overview's live feed. */
export function eventsTail(sessionId: string, n = 20) {
  return open().query(`SELECT * FROM (SELECT * FROM events WHERE session_id=? ORDER BY id DESC LIMIT ?) ORDER BY id`)
    .all(sessionId, Math.min(Math.max(n, 1), 200));
}
/** id → {title,status} for the hypotheses a chain links, so a path reads as words, not ids. */
export function hypothesisTitles(sessionId: string, ids: string[]): Record<string, { title: string; status: string }> {
  if (!ids.length) return {};
  const rows = open().query(`SELECT id, title, status FROM hypotheses WHERE session_id=? AND id IN (${ids.map(() => "?").join(",")})`)
    .all(sessionId, ...ids) as { id: string; title: string; status: string }[];
  return Object.fromEntries(rows.map((r) => [r.id, { title: r.title, status: r.status }]));
}
export function listScreenshots(sessionId: string) {
  return open().query(`SELECT * FROM screenshots WHERE session_id=? ORDER BY created_at DESC`).all(sessionId) as
    { id: string; session_id: string; hypothesis_id: string | null; path: string; caption: string; created_at: number }[];
}
export function getScreenshot(sessionId: string, id: string) {
  return open().query(`SELECT * FROM screenshots WHERE session_id=? AND id=?`).get(sessionId, id) as
    { id: string; path: string; caption: string } | null;
}

// ---- coverage ledger (targets + coverage cells; see plan.ts) ----
export interface TargetRow {
  id: string; session_id: string; name: string; kind: string;
  hosts_json: string; tech: string; note: string; created_at: number; updated_at: number;
  auth_state: string; features_json: string; objects_json: string; roles_json: string;
}
export interface AppFeature { name: string; note?: string }
export interface AppObject { type: string; id?: string; note?: string }
export interface CoverageRow {
  session_id: string; target_id: string; class: string;
  outcome: string; evidence: string; note: string; updated_at: number;
}

export function addTarget(sessionId: string, t: { name: string; kind?: string; hosts?: string[]; tech?: string; note?: string; authState?: string }): string {
  const id = uid("tgt"), ts = now();
  const auth = AUTH_STATES.includes(t.authState as AuthState) ? t.authState! : "unknown";
  open().query(`INSERT INTO targets (id,session_id,name,kind,hosts_json,tech,note,auth_state,created_at,updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?)`)
    .run(id, sessionId, t.name, t.kind ?? "app", JSON.stringify(t.hosts ?? []), t.tech ?? "", t.note ?? "", auth, ts, ts);
  return id;
}
/** Record/extend an application's functionality map: features, testable object types, roles, auth state.
 *  Arrays are merged (deduped by name/type), so the agent can build the map up across several calls. */
export function setAppMap(sessionId: string, id: string, m: { features?: AppFeature[]; objects?: AppObject[]; roles?: string[]; authState?: string }): boolean {
  const d = open();
  const row = d.query(`SELECT features_json, objects_json, roles_json, auth_state FROM targets WHERE session_id=? AND id=?`)
    .get(sessionId, id) as { features_json: string; objects_json: string; roles_json: string; auth_state: string } | null;
  if (!row) return false;
  const parse = <T>(s: string): T[] => { try { const v = JSON.parse(s || "[]"); return Array.isArray(v) ? v : []; } catch { return []; } };
  const mergeBy = <T>(cur: T[], add: T[], key: (x: T) => string): T[] => {
    const seen = new Map(cur.map((x) => [key(x).toLowerCase(), x]));
    for (const x of add) { const k = key(x).toLowerCase(); if (k) seen.set(k, { ...(seen.get(k) ?? {}), ...x }); }
    return [...seen.values()];
  };
  const features = m.features ? mergeBy(parse<AppFeature>(row.features_json), m.features.filter((f) => f?.name), (f) => f.name) : parse<AppFeature>(row.features_json);
  const objects = m.objects ? mergeBy(parse<AppObject>(row.objects_json), m.objects.filter((o) => o?.type), (o) => o.type) : parse<AppObject>(row.objects_json);
  const rolesCur = parse<string>(row.roles_json);
  const roles = m.roles ? [...new Set([...rolesCur, ...m.roles.filter(Boolean)])] : rolesCur;
  const auth = AUTH_STATES.includes(m.authState as AuthState) ? m.authState! : row.auth_state;
  d.query(`UPDATE targets SET features_json=?, objects_json=?, roles_json=?, auth_state=?, updated_at=? WHERE session_id=? AND id=?`)
    .run(JSON.stringify(features), JSON.stringify(objects), JSON.stringify(roles), auth, now(), sessionId, id);
  return true;
}
/** Attach hosts to a target's structured membership (hosts_json), deduped and host-normalised so
 *  they match exchange hosts for the depth/sweep signals. mode "add" extends, "replace" overwrites.
 *  Returns the new member count, or -1 if the target is unknown. This closes the gap where cluster
 *  targets carried only a count in their NAME ("WordPress x46") and an empty host list, so the plan,
 *  the report and the gates could not see — or measure exploration against — the hosts they span. */
export function setTargetHosts(sessionId: string, id: string, hosts: string[], mode: "add" | "replace" = "add"): number {
  const d = open();
  const row = d.query(`SELECT hosts_json FROM targets WHERE session_id=? AND id=?`).get(sessionId, id) as { hosts_json: string } | null;
  if (!row) return -1;
  const cur = mode === "replace" ? [] : (() => { try { const v = JSON.parse(row.hosts_json || "[]"); return Array.isArray(v) ? v as string[] : []; } catch { return []; } })();
  const seen = new Set(cur.map(hostKey));
  const out = [...cur];
  for (const h of hosts) { const k = hostKey(h); if (k && !seen.has(k)) { seen.add(k); out.push(k); } }
  d.query(`UPDATE targets SET hosts_json=?, updated_at=? WHERE session_id=? AND id=?`).run(JSON.stringify(out), now(), sessionId, id);
  return out.length;
}
export const UNCLUSTERED_TARGET = "Unclustered live hosts";
/** Deterministically bind every live host recon found that belongs to NO target, to a single
 *  auto-created catch-all cluster — so the breadth pass and the gates reach it without the model
 *  clustering it by hand. Idempotent: re-running only attaches newly-orphaned hosts. Returns how many
 *  hosts were newly attached and the catch-all target id (null when nothing was orphaned). This is the
 *  fix for "~2,000 live hosts discovered but bound to no application, so never explored". */
export function autoAssignLiveHosts(sessionId: string): { assigned: number; target: string | null } {
  const targets = listTargets(sessionId);
  const membership = new Set<string>();
  for (const t of targets) {
    try { const v = JSON.parse(t.hosts_json || "[]"); if (Array.isArray(v)) for (const h of v) membership.add(hostKey(h)); } catch { /* skip */ }
  }
  const orphans = [...new Set(liveHostAssetValues(sessionId).map(hostKey).filter(Boolean))].filter((h) => !membership.has(h));
  if (!orphans.length) return { assigned: 0, target: null };
  let cid = targets.find((t) => t.name === UNCLUSTERED_TARGET)?.id;
  if (!cid) cid = addTarget(sessionId, { name: UNCLUSTERED_TARGET, kind: "cluster", note: "auto-assigned: live hosts recon proved reachable that belonged to no target — bound here so every one is explored and tested", authState: "unknown" });
  const total = setTargetHosts(sessionId, cid, orphans, "add");
  return { assigned: total < 0 ? 0 : orphans.length, target: cid };
}
/** Set just the auth posture label (informational; set by operator_target_add / operator_app_map). */
export function setTargetAuthState(sessionId: string, id: string, authState: string): boolean {
  if (!AUTH_STATES.includes(authState as AuthState)) return false;
  const r = open().query(`UPDATE targets SET auth_state=?, updated_at=? WHERE session_id=? AND id=?`).run(authState, now(), sessionId, id);
  return (r as { changes: number }).changes > 0;
}
export function listTargets(sessionId: string): TargetRow[] {
  return open().query(`SELECT * FROM targets WHERE session_id=? ORDER BY created_at`).all(sessionId) as TargetRow[];
}
export function getTarget(sessionId: string, id: string): TargetRow | null {
  return open().query(`SELECT * FROM targets WHERE session_id=? AND id=?`).get(sessionId, id) as TargetRow | null;
}
/** Append a line to a target's running knowledge note (what we learned, for the correlation pass). */
export function appendTargetNote(sessionId: string, id: string, line: string) {
  const d = open();
  const row = d.query(`SELECT note FROM targets WHERE session_id=? AND id=?`).get(sessionId, id) as { note: string } | null;
  if (!row) return;
  const note = row.note ? `${row.note}\n${line}` : line;
  d.query(`UPDATE targets SET note=?, updated_at=? WHERE session_id=? AND id=?`).run(note, now(), sessionId, id);
}
/** Upsert one coverage cell (session, target, class). Overwrites an earlier mark for the same cell. */
export function recordCoverage(sessionId: string, c: { targetId: string; cls: string; outcome: string; evidence?: string; note?: string }) {
  open().query(`INSERT INTO coverage (session_id,target_id,class,outcome,evidence,note,updated_at)
                VALUES (?,?,?,?,?,?,?)
                ON CONFLICT(session_id,target_id,class) DO UPDATE SET
                  outcome=excluded.outcome, evidence=excluded.evidence, note=excluded.note, updated_at=excluded.updated_at`)
    .run(sessionId, c.targetId, c.cls, c.outcome, c.evidence ?? "", c.note ?? "", now());
}
export function coverageCells(sessionId: string): CoverageRow[] {
  return open().query(`SELECT * FROM coverage WHERE session_id=? ORDER BY target_id, class`).all(sessionId) as CoverageRow[];
}

/** Record per-host execution: the cluster's check for one risk class was actually run against one
 *  specific host. Bulk upsert on (session, host, class) — hosts are hostKey-normalised to match
 *  hosts_json membership, so re-running a battery updates a host's cell in place. This is the
 *  ledger the host_depth gate reads to refuse "tested one host, asserted the other 45". */
export function recordHostChecks(
  sessionId: string,
  targetId: string,
  items: { host: string; cls: string; outcome: string; evidence?: string; anomaly?: boolean }[],
): number {
  const d = open();
  const stmt = d.query(`INSERT INTO host_checks (session_id,target_id,host,class,outcome,evidence,anomaly,created_at)
                        VALUES (?,?,?,?,?,?,?,?)
                        ON CONFLICT(session_id,host,class) DO UPDATE SET
                          target_id=excluded.target_id, outcome=excluded.outcome,
                          evidence=excluded.evidence, anomaly=excluded.anomaly`);
  let n = 0;
  const ts = now();
  const tx = d.transaction((rows: typeof items) => {
    for (const r of rows) {
      const host = hostKey(r.host);
      if (!host || !r.cls) continue;
      stmt.run(sessionId, targetId, host, r.cls, r.outcome || "clean", r.evidence ?? "", r.anomaly ? 1 : 0, ts);
      n++;
    }
  });
  tx(items);
  return n;
}
/** The (normalised) hosts attached to a target's membership — the units operator_explore_hosts fans
 *  a browser visit across. [] if the target is unknown. */
export function targetHostList(sessionId: string, targetId: string): string[] {
  const row = open().query(`SELECT hosts_json FROM targets WHERE session_id=? AND id=?`).get(sessionId, targetId) as { hosts_json: string } | null;
  if (!row) return [];
  let hs: string[] = [];
  try { const v = JSON.parse(row.hosts_json || "[]"); if (Array.isArray(v)) hs = v as string[]; } catch { /* keep [] */ }
  return [...new Set(hs.map(hostKey).filter(Boolean))];
}
/** The set of a target's hosts already opened in a browser (an 'explored' host_check) — the resume
 *  key so a re-run of operator_explore_hosts skips what it already did. */
export function exploredHostSet(sessionId: string, targetId: string): Set<string> {
  const rows = open().query(`SELECT DISTINCT host FROM host_checks WHERE session_id=? AND target_id=? AND class='explored'`)
    .all(sessionId, targetId) as { host: string }[];
  return new Set(rows.map((r) => r.host));
}
/** Per-target, per-class count of DISTINCT hosts the class was executed against. Aggregated in
 *  SQL (≤ targets×classes rows) so planView stays cheap even when a cluster carries 1,500 hosts. */
export function hostCheckCounts(sessionId: string): Map<string, Map<string, number>> {
  const rows = open().query(
    `SELECT target_id, class, COUNT(DISTINCT host) AS n FROM host_checks WHERE session_id=? GROUP BY target_id, class`,
  ).all(sessionId) as { target_id: string; class: string; n: number }[];
  const out = new Map<string, Map<string, number>>();
  for (const r of rows) {
    let m = out.get(r.target_id);
    if (!m) { m = new Map(); out.set(r.target_id, m); }
    m.set(r.class, r.n);
  }
  return out;
}
/** Per-target count of distinct hosts flagged anomalous (answered differently from the cluster). */
export function hostAnomalyCounts(sessionId: string): Map<string, number> {
  const rows = open().query(
    `SELECT target_id, COUNT(DISTINCT host) AS n FROM host_checks WHERE session_id=? AND anomaly=1 GROUP BY target_id`,
  ).all(sessionId) as { target_id: string; n: number }[];
  return new Map(rows.map((r) => [r.target_id, r.n]));
}
/** The anomalous hosts themselves (for operator_plan / surfacing), capped. */
export function anomalyHosts(sessionId: string, targetId: string, limit = 50): { host: string; class: string; evidence: string }[] {
  return open().query(
    `SELECT host, class, evidence FROM host_checks WHERE session_id=? AND target_id=? AND anomaly=1 ORDER BY host LIMIT ?`,
  ).all(sessionId, targetId, limit) as { host: string; class: string; evidence: string }[];
}
/** Per-host chain leads for the correlation nudge (see chain.ts). Assembles the per-host ledger —
 *  which classes fired on which specific hosts, and which hosts answered differently — into
 *  concrete, host-named chains: replay one bug across the cluster's affected hosts, pivot a leak on a
 *  non-production host to its prod siblings, deep-dive the odd host out. Empty until a battery has run. */
export function hostChainHints(sessionId: string): string[] {
  const d = open();
  const targets = listTargets(sessionId);
  if (!targets.length) return [];
  const foundRows = d.query(`SELECT target_id, host, class FROM host_checks WHERE session_id=? AND outcome='found'`)
    .all(sessionId) as { target_id: string; host: string; class: string }[];
  const anomRows = d.query(`SELECT DISTINCT target_id, host FROM host_checks WHERE session_id=? AND anomaly=1`)
    .all(sessionId) as { target_id: string; host: string }[];
  if (!foundRows.length && !anomRows.length) return [];
  const foundByT = new Map<string, { host: string; cls: string }[]>();
  for (const r of foundRows) { const a = foundByT.get(r.target_id) ?? []; a.push({ host: r.host, cls: r.class }); foundByT.set(r.target_id, a); }
  const anomByT = new Map<string, string[]>();
  for (const r of anomRows) { const a = anomByT.get(r.target_id) ?? []; a.push(r.host); anomByT.set(r.target_id, a); }
  const clusters: ChainCluster[] = targets.map((t) => {
    let hosts: string[] = [];
    try { const v = JSON.parse(t.hosts_json || "[]"); if (Array.isArray(v)) hosts = v as string[]; } catch { /* keep [] */ }
    return { name: t.name, tech: t.tech, hosts, found: foundByT.get(t.id) ?? [], anomalies: anomByT.get(t.id) ?? [] };
  }).filter((c) => c.found.length || c.anomalies.length);
  if (!clusters.length) return [];
  let findingText = "";
  try {
    const rows = d.query(`SELECT COALESCE(detail,'')||' '||COALESCE(reproduce,'')||' '||COALESCE(impact,'') AS t FROM findings WHERE session_id=?`)
      .all(sessionId) as { t: string }[];
    findingText = rows.map((r) => r.t).join("\n");
  } catch { /* evidence columns absent — skip the already-written-up filter */ }
  return computeChainHints({ clusters, findingText });
}

/** Normalise a host for exact per-app matching: lowercase, no scheme/path/port, no leading "*.".
 *  Unlike baseDomain this does NOT collapse to eTLD+1 — api.x.com and shop.x.com are different
 *  apps, and crediting one app's requests to a sibling subdomain is exactly how a per-app depth
 *  floor would get defeated on a single-domain mass scan (every target reading the whole total). */
function hostKey(h: string): string {
  let s = (h || "").toLowerCase().trim().replace(/^[a-z]+:\/\//, "").replace(/^\*\./, "");
  s = s.split("/")[0]!.split("?")[0]!.split("#")[0]!.replace(/\.$/, "").replace(/:\d+$/, "");
  return s;
}
/** How many in-scope hosts are actually tracked in the asset graph (distinct host-kind assets).
 *  The denominator for the recon surfacing gate: recon that never lands here is invisible. */
export function countHostAssets(sessionId: string): number {
  const row = open().query(`SELECT COUNT(DISTINCT value) AS n FROM assets WHERE session_id=? AND kind IN ('host','subdomain')`).get(sessionId) as { n: number } | null;
  return row?.n ?? 0;
}
/** The distinct host assets with a reachability VERDICT — a sweep/probe said live, or a status was
 *  recorded. These are the hosts recon proved reachable; the recon-complete gate holds that every one
 *  of them belongs to an application. (meta.live is JSON true→1; meta.status present means probed.) */
export function liveHostAssetValues(sessionId: string): string[] {
  const rows = open().query(
    `SELECT DISTINCT value FROM assets WHERE session_id=? AND kind IN ('host','subdomain','ip')
       AND (json_extract(meta_json,'$.live')=1 OR json_extract(meta_json,'$.status') IS NOT NULL)`,
  ).all(sessionId) as { value: string }[];
  return rows.map((r) => r.value);
}
/** Count distinct IP-valued host/ip assets that fall inside a CIDR — the deterministic evidence that
 *  a declared range was actually scanned (recon landed in it), not skipped. Only called for CIDR
 *  scope entries (rare), so loading the IP-shaped asset values is cheap. */
export function assetsInCidr(sessionId: string, cidr: string): number {
  const rows = open().query(
    `SELECT DISTINCT value FROM assets WHERE session_id=? AND kind IN ('host','subdomain','ip')
       AND value GLOB '[0-9]*.[0-9]*.[0-9]*.[0-9]*'`,
  ).all(sessionId) as { value: string }[];
  let n = 0;
  for (const r of rows) if (ipInCidr(r.value, cidr)) n++;
  return n;
}
/** The largest host count the agent's own recon evidence claims — parsed from the recon cells'
 *  text ("640 live hosts", "2,000 resolved", "180 subdomains"). Used only to compare against what
 *  it actually recorded; operator can't independently know the true count, so it holds the agent to
 *  its own numbers. "live" wins over "resolved"/"subdomains" when several appear in one cell. */
export function maxClaimedHosts(cells: { class: string; evidence?: string | null; note?: string | null }[]): number {
  let best = 0;
  const re = /(\d[\d,]*)\s*(live|resolved|unique)?\s*(?:in-scope\s+)?(hosts?|subdomains?)\b/gi;
  for (const c of cells) {
    const text = `${c.evidence ?? ""} ${c.note ?? ""}`;
    let m: RegExpExecArray | null;
    while ((m = re.exec(text))) {
      const n = parseInt(m[1]!.replace(/,/g, ""), 10);
      if (Number.isFinite(n)) best = Math.max(best, n);
    }
  }
  return best;
}

/** The largest LIVE-host count the agent's recon evidence claims — like maxClaimedHosts, but only
 *  counts numbers qualified as "live" ("2,964 live hosts", "258 live web hosts"). This is the real
 *  explorable surface (httpx-live), and the denominator for the breadth-sweep gate: a mass scope
 *  resolves many names but only the live ones are worth touching. Returns 0 when recon never stated
 *  a live count — the gate then stays quiet rather than guess a denominator. */
export function maxClaimedLiveHosts(cells: { class: string; evidence?: string | null; note?: string | null }[]): number {
  let best = 0;
  const re = /(\d[\d,]*)\s*live\s+(?:in-scope\s+)?(?:web\s+)?hosts?\b/gi;
  for (const c of cells) {
    const text = `${c.evidence ?? ""} ${c.note ?? ""}`;
    let m: RegExpExecArray | null;
    while ((m = re.exec(text))) {
      const n = parseInt(m[1]!.replace(/,/g, ""), 10);
      if (Number.isFinite(n)) best = Math.max(best, n);
    }
  }
  return best;
}
/** How many distinct in-scope hosts operator actually touched (made ≥1 HTTP exchange to). The
 *  numerator for the breadth-sweep gate: recon that claims N live hosts but touches a handful has
 *  explored the perimeter, not the hosts. operator_sweep records a light exchange per live host, so
 *  sweeping a cluster moves this number by the cluster's size. */
export function touchedHosts(sessionId: string): number {
  return exchangeHostHits(sessionId).size;
}

/** Distinct (method + path) HTTP exchanges per exact host — the real-interaction signal behind the
 *  coverage gate's depth floor. Keyed by full host so it credits only the app actually hit. Re-hitting
 *  one URL counts once, so "depth" means breadth of surface exercised, not a retry loop. */
export function exchangeHostHits(sessionId: string): Map<string, number> {
  const rows = open().query(`SELECT method, url FROM exchanges WHERE session_id=?`).all(sessionId) as { method: string; url: string }[];
  const perHost = new Map<string, Set<string>>();
  for (const r of rows) {
    let host = "", path = "";
    try { const u = new URL(r.url); host = u.host; path = u.pathname; }
    catch { const m = (r.url || "").match(/^[a-z]+:\/\/([^/]+)(\/[^?#]*)?/i); if (m) { host = m[1]!; path = m[2] || "/"; } }
    const k = hostKey(host);
    if (!k) continue;
    const set = perHost.get(k) ?? new Set<string>();
    set.add(`${(r.method || "GET").toUpperCase()} ${path}`);
    perHost.set(k, set);
  }
  const out = new Map<string, number>();
  for (const [k, set] of perHost) out.set(k, set.size);
  return out;
}

/** Assemble the full plan view: the recon checklist, every target with its coverage, and the
 *  derived phase. Shared by the recorder's plan_get tool, the server's plan endpoint, and the
 *  orchestrator's coverage gate, so all three agree. */
export function planView(sessionId: string) {
  const cells = coverageCells(sessionId);
  const byTarget = new Map<string, CoverageRow[]>();
  for (const c of cells) {
    const a = byTarget.get(c.target_id) ?? [];
    a.push(c); byTarget.set(c.target_id, a);
  }
  const reconCells = byTarget.get(RECON_TARGET) ?? [];
  const reconCovered = reconCells.map((c) => c.class);
  const parseArr = (s: string) => { try { const v = JSON.parse(s || "[]"); return Array.isArray(v) ? v : []; } catch { return []; } };
  // Real interaction per target, matched by the exchange URL's host to the target's hosts. This is
  // the depth signal the coverage gate uses: a filled checklist with near-zero exchanges and no map
  // is a claim, not a tested app. Counts distinct method+path so re-hitting one URL isn't "depth".
  const exByHost = exchangeHostHits(sessionId);
  const hcc = hostCheckCounts(sessionId);        // per-target per-class distinct hosts executed
  const anomByTarget = hostAnomalyCounts(sessionId);
  const targets = listTargets(sessionId).map((t) => {
    const tc = byTarget.get(t.id) ?? [];
    const covered = tc.map((c) => c.class);
    const hosts = parseArr(t.hosts_json) as string[];
    const features = parseArr(t.features_json) as AppFeature[];
    const exchanges = hosts.reduce((n, h) => n + (exByHost.get(hostKey(h)) ?? 0), 0);
    const hostClass: Record<string, number> = {};
    const perClass = hcc.get(t.id);
    if (perClass) for (const [cls, n] of perClass) hostClass[cls] = n;
    return {
      id: t.id, name: t.name, kind: t.kind, tech: t.tech, note: t.note,
      hosts,
      authState: t.auth_state || "unknown",
      features,
      objects: parseArr(t.objects_json) as AppObject[],
      roles: parseArr(t.roles_json) as string[],
      cells: tc.map((c) => ({ class: c.class, outcome: c.outcome, evidence: c.evidence, note: c.note })),
      blocked: tc.filter((c) => c.outcome === "blocked").map((c) => c.class),
      skills: matchedSkills(`${t.tech ?? ""} ${t.note ?? ""}`).map((s) => s.id),
      covered, pending: pendingOf(APP_KEYS, covered),
      exchanges, mapped: features.length > 0,
      liveHosts: hosts.length, hostClass, anomalies: anomByTarget.get(t.id) ?? 0,
      explored: perClass?.get("explored") ?? 0, // distinct hosts opened in a browser (operator_explore_hosts)
    };
  });
  let scope: { kind?: string; value: string }[] = [];
  try { scope = JSON.parse(getSession(sessionId)?.scope_json || "[]"); } catch { /* keep [] */ }
  const scopeDomains = scopeDomainsOf(scope);
  const scopeGap = scopeGapOf(scopeDomains, targets);
  // Deterministic recon-complete signals (plan.ts recon_complete gate). (1) Every live host — one recon
  // proved reachable — must belong to some application: count the live host assets that are in no
  // target's membership. (2) Every declared IP RANGE is finite, so it must be scanned: a CIDR with no
  // recon landing (no in-range asset, no recon cell naming it) was skipped.
  const membership = new Set<string>();
  for (const t of targets) for (const h of t.hosts) membership.add(hostKey(h));
  const liveVals = liveHostAssetValues(sessionId);
  const unassignedLiveHosts = liveVals.length > 100_000 ? 0 : liveVals.filter((h) => !membership.has(hostKey(h))).length;
  const reconText = reconCells.map((c) => `${c.evidence ?? ""} ${c.note ?? ""}`).join(" ");
  const isCidr = (s: { kind?: string; value: string }) => s.kind === "cidr" || /^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(s.value || "");
  const unscannedRanges = scope.filter(isCidr).map((s) => s.value)
    .filter((cidr) => !reconText.includes(cidr) && assetsInCidr(sessionId, cidr) === 0);
  const state: PlanState = {
    reconPending: pendingOf(RECON_KEYS, reconCovered),
    targets: targets.map((t) => ({
      id: t.id, name: t.name, covered: t.covered, pending: t.pending,
      authState: t.authState, exchanges: t.exchanges, mapped: t.mapped,
      cells: t.cells.map((c) => ({ class: c.class, outcome: c.outcome })),
      liveHosts: t.liveHosts, hostClass: t.hostClass, anomalies: t.anomalies, explored: t.explored,
    })),
    scopeGap,
    claimedHosts: maxClaimedHosts(reconCells.map((c) => ({ class: c.class, evidence: c.evidence, note: c.note }))),
    hostAssets: countHostAssets(sessionId),
    claimedLiveHosts: maxClaimedLiveHosts(reconCells.map((c) => ({ class: c.class, evidence: c.evidence, note: c.note }))),
    touchedHosts: exByHost.size,
    unassignedLiveHosts, unscannedRanges,
  };
  return {
    phase: derivePhase(state),
    recon: { covered: reconCovered, pending: state.reconPending, cells: reconCells.map((c) => ({ class: c.class, outcome: c.outcome, evidence: c.evidence, note: c.note })) },
    targets, scope: { domains: scopeDomains, gap: scopeGap }, state,
  };
}

// ---- intent frontier (the exploration graph; see frontier.ts) ----
export interface IntentRow {
  id: string; session_id: string; target_id: string; class: string; title: string;
  rationale: string; status: string; priority: number; source: string; result: string;
  scope: string; created_at: number; updated_at: number;
}
const INTENT_KEY = (t: string, c: string, title: string) => `${t}\u0000${c}\u0000${title}`;

/** Merge `add` into `cur`, keeping the first of each key (module-level twin of setAppMap's local). */
function mergeByKey<T>(cur: T[], add: T[], key: (x: T) => string): T[] {
  const seen = new Set(cur.map(key));
  const out = [...cur];
  for (const x of add) { const k = key(x); if (k && !seen.has(k)) { seen.add(k); out.push(x); } }
  return out;
}

const CRAWL_FOLD_CAP = 40; // crawled endpoints folded into one target's frontier input (bounds a huge crawl)
/** Map crawled endpoint/url assets onto the target that owns their host, as app-map fragments. This is
 *  the crawl→graph loop: katana/ffuf/gau/browser output lands in the assets table, and here it becomes
 *  per-endpoint/object frontier leads without the model re-typing anything. Derivation-time only —
 *  nothing persisted (syncIntents' INSERT OR IGNORE dedups, assets only grow, so it stays stable). */
function crawlAssetMap(sessionId: string, targets: { id: string; hosts: string[] }[]): Map<string, { features: AppFeature[]; objects: AppObject[] }> {
  const out = new Map<string, { features: AppFeature[]; objects: AppObject[] }>();
  const hostToTarget = new Map<string, string>();
  for (const t of targets) for (const h of t.hosts) hostToTarget.set(hostKey(h), t.id);
  if (!hostToTarget.size) return out;
  let rows: { value: string }[] = [];
  try { rows = open().query(`SELECT value FROM assets WHERE session_id=? AND kind IN ('endpoint','url')`).all(sessionId) as { value: string }[]; }
  catch { return out; }
  if (!rows.length) return out;
  const linesByTarget = new Map<string, string[]>();
  for (const r of rows) {
    const m = r.value.match(/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|GRAPHQL)\s+(\S.*)$/i);
    const urlPart = (m ? m[2]! : r.value).trim();
    let host = "";
    try { host = new URL(urlPart).host; } catch { continue; }
    const tid = hostToTarget.get(hostKey(host));
    if (!tid) continue;
    const arr = linesByTarget.get(tid) ?? []; arr.push(r.value); linesByTarget.set(tid, arr);
  }
  for (const [tid, lines] of linesByTarget) {
    const map = crawlToMap(lines.join("\n"), CRAWL_FOLD_CAP);
    if (map.features.length || map.objects.length) out.set(tid, { features: map.features as AppFeature[], objects: map.objects as AppObject[] });
  }
  return out;
}

/** Reconcile the persisted intent frontier with the current graph (idempotent, cheap).
 *  Derives the uncovered directions, inserts the new ones, prunes planner intents that are no
 *  longer a live direction (class got covered / gap closed), and closes any intent — agent's
 *  included — whose (target,class) now has a recorded coverage cell. The frontier can't trap:
 *  cover the class and its intents clear. Called by the recorder after a graph change and by
 *  reads (frontier/intentCounts), never inside planView (which stays side-effect free). */
export function syncIntents(sessionId: string): void {
  const view = planView(sessionId);
  const crawl = crawlAssetMap(sessionId, view.targets.map((t) => ({ id: t.id, hosts: t.hosts })));
  const derived = rankIntents(deriveIntents({
    targets: view.targets.map((t) => {
      const extra = crawl.get(t.id);
      return {
        id: t.id, name: t.name, authState: t.authState, pending: t.pending,
        // fold crawled endpoint/url assets into the map so the frontier grows from the crawl itself
        features: extra ? mergeByKey(t.features, extra.features, (f) => f.name) : t.features,
        objects: extra ? mergeByKey(t.objects, extra.objects, (o) => o.type) : t.objects,
      };
    }),
    reconPending: view.state.reconPending,
    scopeGap: view.scope.gap,
  }));
  const d = open(); const ts = now();
  const derivedKeys = new Set(derived.map((i) => INTENT_KEY(i.targetId, i.cls, i.title)));
  const ins = d.query(`INSERT OR IGNORE INTO intents (id,session_id,target_id,class,title,rationale,status,priority,source,result,scope,created_at,updated_at)
                       VALUES (?,?,?,?,?,?, 'open', ?, 'planner', '', ?, ?, ?)`);
  for (const i of derived) ins.run(uid("int"), sessionId, i.targetId, i.cls, i.title, i.rationale, i.priority, i.scope, ts, ts);
  // prune planner intents that are no longer proposed (the direction is covered or gone)
  const stale = d.query(`SELECT id,target_id,class,title FROM intents WHERE session_id=? AND source='planner' AND status IN ('open','active')`)
    .all(sessionId) as { id: string; target_id: string; class: string; title: string }[];
  for (const r of stale) if (!derivedKeys.has(INTENT_KEY(r.target_id, r.class, r.title)))
    d.query(`UPDATE intents SET status='done', result='resolved', updated_at=? WHERE id=?`).run(ts, r.id);
  // Close GENERIC class intents (scope='') whose class is now recorded in coverage — covers
  // agent-added class intents too. Concrete intents (scope<>'': a specific endpoint/object) are
  // NOT cleared by one class cell: breadth means each must be worked or closed on its own. This is
  // the fix for the ~50% plateau — one SQLi no longer marks the whole injection class "done".
  for (const c of coverageCells(sessionId))
    d.query(`UPDATE intents SET status='done', result=?, updated_at=? WHERE session_id=? AND target_id=? AND class=? AND scope='' AND status IN ('open','active')`)
      .run(c.outcome, ts, sessionId, c.target_id, c.class);
  closeEndpointIntentsFromFindings(d, sessionId, ts);
}

// Breadth credit: auto-close an endpoint-scoped intent once a finding references that endpoint, so
// the frontier reflects real progress even when the agent forgets to close it by hand. REST paths
// only (a distinctive "/path" token); GraphQL and short scopes close manually. Best-effort.
const ENDPOINT_SCOPE = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) /;
function closeEndpointIntentsFromFindings(d: Database, sessionId: string, ts: number): void {
  try {
    const scoped = d.query(`SELECT id, scope FROM intents WHERE session_id=? AND status IN ('open','active') AND scope<>''`)
      .all(sessionId) as { id: string; scope: string }[];
    const eps = scoped.filter((r) => ENDPOINT_SCOPE.test(r.scope));
    if (!eps.length) return;
    const fx = d.query(`SELECT COALESCE(detail,'')||' '||COALESCE(request,'')||' '||COALESCE(response,'')||' '||COALESCE(command,'')||' '||COALESCE(output,'')||' '||COALESCE(reproduce,'')||' '||COALESCE(impact,'') t
                        FROM findings WHERE session_id=?`).all(sessionId) as { t: string }[];
    if (!fx.length) return;
    const hay = fx.map((x) => x.t).join("\n");
    for (const r of eps) {
      const path = r.scope.slice(r.scope.indexOf(" ") + 1);
      const token = path.split(/[{:]/)[0]!; // static prefix before the first id placeholder
      if (token.length >= 5 && token.includes("/") && hay.includes(token))
        d.query(`UPDATE intents SET status='done', result='found', updated_at=? WHERE id=?`).run(ts, r.id);
    }
  } catch { /* evidence columns absent or query failed — skip auto-close */ }
}

/** How many concrete (endpoint/object) intents are still open — the breadth the frontier gate
 *  holds the finish on. Does not sync (callers that care already did, or want the cheap read). */
export function openScopedIntents(sessionId: string): number {
  const r = open().query(`SELECT COUNT(*) n FROM intents WHERE session_id=? AND scope<>'' AND status IN ('open','active')`)
    .get(sessionId) as { n: number };
  return r?.n ?? 0;
}
/** The open frontier, ranked, with each intent's target name resolved. Syncs first so it is live. */
export function frontier(sessionId: string, limit = 8) {
  syncIntents(sessionId);
  const names = new Map(listTargets(sessionId).map((t) => [t.id, t.name] as const));
  const rows = open().query(`SELECT id,target_id,class,title,rationale,status,priority,source,scope FROM intents
                             WHERE session_id=? AND status IN ('open','active') ORDER BY priority DESC, title ASC LIMIT ?`)
    .all(sessionId, limit) as Omit<IntentRow, "session_id" | "result" | "created_at" | "updated_at">[];
  return rows.map((r) => ({ ...r, targetName: r.target_id === RECON_TARGET ? "recon" : (names.get(r.target_id) || (r.target_id ? r.target_id : "scope")) }));
}
/** Counts by status (open/active/done/refuted) + total. Syncs first. */
export function intentCounts(sessionId: string) {
  syncIntents(sessionId);
  const d = open();
  const out: Record<string, number> = { open: 0, active: 0, done: 0, refuted: 0, total: 0 };
  for (const r of d.query(`SELECT status k, COUNT(*) n FROM intents WHERE session_id=? GROUP BY status`).all(sessionId) as { k: string; n: number }[]) {
    out[r.k] = r.n; out.total += r.n;
  }
  return out;
}
/** The agent writes a direction it discovered into the frontier. Deduped by (target,class,title). */
export function addIntent(sessionId: string, i: { title: string; targetId?: string; cls?: string; rationale?: string; priority?: number }): string | null {
  const id = uid("int"), ts = now();
  const r = open().query(`INSERT OR IGNORE INTO intents (id,session_id,target_id,class,title,rationale,status,priority,source,result,created_at,updated_at)
                          VALUES (?,?,?,?,?,?, 'open', ?, 'agent', '', ?, ?)`)
    .run(id, sessionId, i.targetId ?? "", i.cls ?? "", i.title, i.rationale ?? "", i.priority ?? 75, ts, ts);
  return (r as { changes: number }).changes > 0 ? id : null;
}
/** The agent closes an intent: done (handled) or refuted (tested, no bug). */
export function closeIntent(sessionId: string, id: string, status: "done" | "refuted", result?: string): boolean {
  const st = status === "refuted" ? "refuted" : "done";
  const r = open().query(`UPDATE intents SET status=?, result=?, updated_at=? WHERE session_id=? AND id=? AND status IN ('open','active')`)
    .run(st, result ?? "", now(), sessionId, id);
  return (r as { changes: number }).changes > 0;
}
export function listIntents(sessionId: string): IntentRow[] {
  return open().query(`SELECT * FROM intents WHERE session_id=? ORDER BY priority DESC, created_at`).all(sessionId) as IntentRow[];
}

// ---- skills (editable attack playbooks; see skills.ts) ----
interface SkillRow { id: string; title: string; match_json: string; classes_json: string; summary: string; body: string; enabled: number; builtin: number; updated_at: number; }
function rowToSkill(r: SkillRow): Skill {
  return {
    id: r.id, title: r.title, match: JSON.parse(r.match_json || "[]"), classes: JSON.parse(r.classes_json || "[]"),
    summary: r.summary, body: r.body, enabled: !!r.enabled, builtin: !!r.builtin, updatedAt: r.updated_at,
  };
}
/**
 * Insert any built-in default whose id isn't already present. Runs on every open, so an upgrade
 * that ships new built-ins reaches existing installs — without overwriting a user's edit to an
 * existing skill (we only insert missing ids, never update) or re-adding one they deleted on a
 * fresh DB (first open seeds all, so a later delete sticks).
 */
function seedSkills(d: Database): void {
  const have = new Set((d.query("SELECT id FROM skills").all() as { id: string }[]).map((r) => r.id));
  const ins = d.query(`INSERT OR IGNORE INTO skills (id,title,match_json,classes_json,summary,body,enabled,builtin,updated_at) VALUES (?,?,?,?,?,?,?,?,?)`);
  const t = now();
  for (const s of DEFAULT_SKILLS)
    if (!have.has(s.id)) ins.run(s.id, s.title, JSON.stringify(s.match), JSON.stringify(s.classes), s.summary, s.body, 1, 1, t);
}
/** All skills, newest-edited first (built-ins keep their seed order via id). */
export function listSkills(): Skill[] {
  return (open().query("SELECT * FROM skills ORDER BY builtin DESC, updated_at DESC, id").all() as SkillRow[]).map(rowToSkill);
}
export function getSkillRow(id: string): Skill | undefined {
  const r = open().query("SELECT * FROM skills WHERE id=?").get(id) as SkillRow | null;
  return r ? rowToSkill(r) : undefined;
}
/** Enabled skills whose fingerprints match the given text (target tech/note). */
export function matchedSkills(text: string | undefined): Skill[] {
  return matchSkills(listSkills(), text);
}
/** Resolve a skill by id or query, enabled only — what operator_skill serves. */
export function resolveSkillFor(query: string): Skill | undefined {
  return resolveSkill(listSkills().filter((s) => s.enabled), query);
}
/** Create or replace a skill. Returns the stored row. */
export function upsertSkill(s: Skill): Skill {
  open().query(`INSERT INTO skills (id,title,match_json,classes_json,summary,body,enabled,builtin,updated_at)
                VALUES (?,?,?,?,?,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET title=excluded.title, match_json=excluded.match_json,
                  classes_json=excluded.classes_json, summary=excluded.summary, body=excluded.body,
                  enabled=excluded.enabled, updated_at=excluded.updated_at`)
    .run(s.id, s.title, JSON.stringify(s.match), JSON.stringify(s.classes ?? []), s.summary ?? "", s.body,
         s.enabled === false ? 0 : 1, s.builtin ? 1 : (getSkillRow(s.id)?.builtin ? 1 : 0), now());
  return getSkillRow(s.id)!;
}
export function setSkillEnabled(id: string, enabled: boolean): void {
  open().query("UPDATE skills SET enabled=?, updated_at=? WHERE id=?").run(enabled ? 1 : 0, now(), id);
}
export function deleteSkill(id: string): void {
  open().query("DELETE FROM skills WHERE id=?").run(id);
}
/** Log a skill the agent asked for that didn't resolve (the skill-gap backlog). */
export function recordSkillMiss(sessionId: string | null, query: string): void {
  open().query("INSERT INTO skill_misses (session_id,query,created_at) VALUES (?,?,?)").run(sessionId, query.slice(0, 128), now());
}
/** Requested-but-missing skills, most-wanted first — the evidence-backed backlog. */
export function skillMissReport(limit = 50): { query: string; count: number; last_at: number }[] {
  return open().query(`SELECT query, COUNT(*) count, MAX(created_at) last_at FROM skill_misses
                       GROUP BY query ORDER BY count DESC, last_at DESC LIMIT ?`).all(limit) as any;
}

export function eventsSince(sessionId: string, afterId = 0, limit = 200) {
  return open().query(`SELECT * FROM events WHERE session_id=? AND id>? ORDER BY id LIMIT ?`)
    .all(sessionId, afterId, limit);
}

/** Everything about a session, one JSON object — for offline analysis / download. */
export function exportAll(sessionId: string) {
  const d = open();
  const all = (t: string) => d.query(`SELECT * FROM ${t} WHERE session_id=? ORDER BY created_at`).all(sessionId);
  return {
    session: getSession(sessionId), counts: counts(sessionId),
    hypotheses: all("hypotheses"), findings: all("findings"), chains: all("chains"),
    screenshots: all("screenshots"), assets: all("assets"), exchanges: all("exchanges"),
    targets: all("targets"), plan: planView(sessionId),
    coverage: d.query(`SELECT * FROM coverage WHERE session_id=? ORDER BY target_id, class`).all(sessionId),
    events: d.query(`SELECT * FROM events WHERE session_id=? ORDER BY id`).all(sessionId),
  };
}
