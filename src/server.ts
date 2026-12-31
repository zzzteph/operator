/**
 * server — Bun HTTP. Serves the UI and a small JSON API. Every list endpoint
 * filters + paginates server-side and returns a total, so the browser never
 * holds more than one page (built to stay quick at 10k+ rows). Live updates ride
 * a lightweight SSE tick (counts + latest event id), and the page refetches the
 * page it is showing — we never stream thousands of rows down a socket.
 */
import { rmSync } from "node:fs";
import * as store from "./store.ts";
import { LIST_PRICES, PRICES_AS_OF, CNY_PER_USD, listPrice } from "./prices.ts";
import * as log from "./log.ts";
import * as auth from "./auth.ts";
import { badScopeLines, parseScope } from "./scope.ts";
import * as bb from "./bugbounty.ts";
import { listModels, verifyProvider } from "./verify.ts";
import { VERSION } from "./version.ts";
import { validateSkill, type Skill } from "./skills.ts";
import * as exportArtifacts from "./export.ts";
import { zipSync } from "./zip.ts";

const DIR = new URL("../web/", import.meta.url).pathname;
store.open();

const json = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } });
const bad = (msg: string, status = 400) => json({ error: msg }, status);
// Per-session tool-output override from a request body: { toolMaxLines, toolMaxBytes }. Either
// may be omitted (falls back to the global default). Returns undefined when neither is set.
function parseToolOutput(b: any): { maxLines?: number; maxBytes?: number } | undefined {
  const o: { maxLines?: number; maxBytes?: number } = {};
  const lines = Number(b?.toolMaxLines), bytes = Number(b?.toolMaxBytes);
  if (Number.isFinite(lines) && lines > 0) o.maxLines = store.clampLines(lines);
  if (Number.isFinite(bytes) && bytes > 0) o.maxBytes = store.clampBytes(bytes);
  return o.maxLines || o.maxBytes ? o : undefined;
}
const scopeError = (lines: string[]) =>
  `${lines.length === 1 ? "This scope line isn't" : "These scope lines aren't"} a domain, *.domain, IP, CIDR or URL: ${lines.join(", ")}`;

function pageParams(u: URL): store.PageQuery {
  const g = (k: string) => u.searchParams.get(k) ?? undefined;
  return {
    q: g("q"), status: g("status"), severity: g("severity"), kind: g("kind"),
    sort: g("sort"), dir: g("dir"),
    limit: g("limit") ? Number(g("limit")) : undefined,
    offset: g("offset") ? Number(g("offset")) : undefined,
  };
}

// Custom MCP servers a run may attach. We normalize to opencode's shape and drop
// anything malformed. "operator" is reserved for the recorder and never overridable.
// local → a command (string is split on whitespace); remote → an https URL.
interface McpServer { name: string; type: "local" | "remote"; command?: string[]; url?: string; env?: Record<string, string>; }
// USD per 1M tokens, as typed on the profile form. Both input and output, or nothing.
function normalizePrice(v: any): store.Price | null {
  const num = (x: unknown) => (x === "" || x == null ? NaN : Number(x));
  const input = num(v?.input), output = num(v?.output), cacheRead = num(v?.cacheRead);
  if (!(input >= 0 && output >= 0)) return null;
  return { input, output, ...(cacheRead >= 0 ? { cacheRead } : {}) };
}

function normalizeMcp(input: unknown): McpServer[] {
  if (!Array.isArray(input)) return [];
  const out: McpServer[] = [];
  for (const raw of input.slice(0, 10)) {
    const m = raw as any;
    const name = typeof m?.name === "string" ? m.name.trim().slice(0, 40) : "";
    if (!name || name === "operator" || out.some((x) => x.name === name)) continue;
    if (m.type === "remote") {
      const url = typeof m.url === "string" ? m.url.trim() : "";
      if (/^https?:\/\//i.test(url)) out.push({ name, type: "remote", url });
    } else {
      let cmd = m.command;
      if (typeof cmd === "string") cmd = cmd.trim().split(/\s+/).filter(Boolean);
      if (Array.isArray(cmd) && cmd.length) {
        const env = m.env && typeof m.env === "object" ? m.env : undefined;
        out.push({ name, type: "local", command: cmd.map(String), ...(env ? { env } : {}) });
      }
    }
  }
  return out;
}

// Static files had no cache headers, so a browser (or a proxy) could keep serving a stale
// app.js/style.css across an image update — the UI code wouldn't change even on a new version.
// Fix: index.html is always revalidated and stamps its asset URLs with ?v=VERSION; a request that
// carries that stamp is treated as immutable (safe to cache hard, since the URL changes each release).
async function serveStatic(path: string, versioned = false): Promise<Response> {
  const safe = path.replace(/\.\.+/g, ".").replace(/^\/+/, "");
  const name = safe || "index.html";
  const file = Bun.file(DIR + name);
  if (!(await file.exists())) return new Response("not found", { status: 404 });
  if (name === "index.html") {
    // Stamp the entry document's own asset refs so each release busts the cache.
    const html = (await file.text()).replace(/\/(app\.js|style\.css)"/g, `/$1?v=${VERSION}"`);
    return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-cache" } });
  }
  const cache = versioned ? "public, max-age=31536000, immutable" : "no-cache";
  return new Response(file, { headers: { "cache-control": cache } });
}

const server = Bun.serve({
  port: Number(process.env.PORT || 8080),
  idleTimeout: 120,
  async fetch(req) {
    const u = new URL(req.url);
    const p = u.pathname;

    // ---- static UI (the app shell carries no data; everything sensitive is behind
    // the gated API below, and the SPA shows a login screen when the API says 401) ----
    if (req.method === "GET" && !p.startsWith("/api/")) {
      if (p === "/") return serveStatic("index.html");
      return serveStatic(p, u.searchParams.has("v"));
    }

    // ---- auth gate: only login + version are open; every other API needs a session ----
    try {
      if (p === "/api/login" && req.method === "POST") {
        const b = await req.json().catch(() => ({})) as any;
        const u = auth.check(String(b.user ?? ""), String(b.password ?? ""));
        if (!u) return bad("wrong username or password", 401);
        const tok = auth.issueToken(u.id);
        return new Response(JSON.stringify({ ok: true, user: u.username, role: u.role }), {
          status: 200, headers: { "content-type": "application/json", "set-cookie": auth.setCookie(tok) },
        });
      }
      if (p === "/api/version") return json({ version: VERSION });

      const meU = auth.currentUser(req);
      if (!meU) return bad("auth required", 401);
      const adminOnly = () => meU.role === "admin";

      if (p === "/api/me" && req.method === "GET") return json({ user: meU.username, role: meU.role });
      if (p === "/api/skills" && req.method === "GET") return json({ skills: store.listSkills(), missing: store.skillMissReport(30) });
      if (p === "/api/skills" && req.method === "POST") {
        const bodyIn = (await req.json().catch(() => null)) as Partial<Skill> | null;
        if (!bodyIn) return bad("invalid JSON");
        const skill: Skill = {
          id: String(bodyIn.id ?? "").trim().toLowerCase(),
          title: String(bodyIn.title ?? "").trim(),
          match: Array.isArray(bodyIn.match) ? bodyIn.match.map((m) => String(m).trim().toLowerCase()).filter(Boolean) : [],
          classes: Array.isArray(bodyIn.classes) ? bodyIn.classes.map(String) : [],
          summary: String(bodyIn.summary ?? "").trim(),
          body: String(bodyIn.body ?? ""),
          enabled: bodyIn.enabled !== false,
        };
        const err = validateSkill(skill);
        if (err) return bad(err);
        return json({ skill: store.upsertSkill(skill) });
      }
      if (p === "/api/skills/import" && req.method === "POST") {
        const bodyIn = (await req.json().catch(() => null)) as { skills?: Partial<Skill>[] } | null;
        const arr = bodyIn?.skills;
        if (!Array.isArray(arr)) return bad("expected { skills: [...] }");
        const imported: string[] = [], errors: string[] = [];
        for (const raw of arr) {
          const skill: Skill = {
            id: String(raw.id ?? "").trim().toLowerCase(), title: String(raw.title ?? "").trim(),
            match: Array.isArray(raw.match) ? raw.match.map((m) => String(m).trim().toLowerCase()).filter(Boolean) : [],
            classes: Array.isArray(raw.classes) ? raw.classes.map(String) : [],
            summary: String(raw.summary ?? "").trim(), body: String(raw.body ?? ""), enabled: raw.enabled !== false,
          };
          const err = validateSkill(skill);
          if (err) { errors.push(`${skill.id || "?"}: ${err}`); continue; }
          store.upsertSkill(skill); imported.push(skill.id);
        }
        return json({ imported, errors });
      }
      if (p === "/api/skills/missing" && req.method === "GET") return json({ missing: store.skillMissReport(100) });
      {
        const m = p.match(/^\/api\/skills\/([a-z0-9-]{2,32})$/);
        if (m && req.method === "DELETE") { store.deleteSkill(m[1]!); return json({ ok: true }); }
        if (m && req.method === "PATCH") {
          const bodyIn = (await req.json().catch(() => null)) as { enabled?: boolean } | null;
          if (bodyIn && typeof bodyIn.enabled === "boolean") { store.setSkillEnabled(m[1]!, bodyIn.enabled); return json({ ok: true }); }
          return bad("expected { enabled: boolean }");
        }
      }
      if (p === "/api/logout" && req.method === "POST") {
        const tok = auth.tokenOf(req); if (tok) auth.revoke(tok);
        return new Response(JSON.stringify({ ok: true }), {
          status: 200, headers: { "content-type": "application/json", "set-cookie": auth.clearCookie() },
        });
      }

      // ---- account: a signed-in user changes their own password (needs the current one) ----
      if (p === "/api/account/password" && req.method === "POST") {
        const b = await req.json().catch(() => ({})) as any;
        if (!store.verifyUserPassword(meU.username, String(b.current ?? ""))) return bad("your current password is wrong", 400);
        const next = String(b.next ?? "");
        if (next.length < 4) return bad("the new password must be at least 4 characters", 400);
        store.setUserPassword(meU.id, next);
        return json({ ok: true });
      }

      // ---- users: admin only. A plain user can change only their own password (above). ----
      if (p === "/api/users") {
        if (!adminOnly()) return bad("only an admin can manage users", 403);
        if (req.method === "GET") return json(store.listUsers().map(store.userPublic));
        if (req.method === "POST") {
          const b = await req.json().catch(() => ({})) as any;
          const username = String(b.username ?? "").trim().toLowerCase();
          const password = String(b.password ?? "");
          const role = b.role === "admin" ? "admin" : "user";
          if (!/^[a-z0-9][a-z0-9._@-]{0,63}$/.test(username)) return bad("username: letters, digits and . _ - @, starting with a letter or digit, up to 64 characters", 400);
          if (password.length < 4) return bad("the password must be at least 4 characters", 400);
          if (store.getUserByName(username)) return bad("that username is already taken", 409);
          return json(store.userPublic(store.createUser({ username, password, role })), 201);
        }
      }
      const um = p.match(/^\/api\/users\/([^/]+)$/);
      if (um) {
        if (!adminOnly()) return bad("only an admin can manage users", 403);
        const target = store.getUser(um[1]!);
        if (!target) return bad("no such user", 404);
        if (req.method === "POST" || req.method === "PATCH") {
          const b = await req.json().catch(() => ({})) as any;
          if (b.role === "admin" || b.role === "user") {
            if (b.role === "user" && target.role === "admin" && store.countAdmins(target.id) === 0)
              return bad("this is the last admin — make another user an admin first", 400);
            store.setUserRole(target.id, b.role);
          }
          if (b.password != null) {
            const pw = String(b.password);
            if (pw.length < 4) return bad("the password must be at least 4 characters", 400);
            store.setUserPassword(target.id, pw);
          }
          return json(store.userPublic(store.getUser(target.id)!));
        }
        if (req.method === "DELETE") {
          if (target.id === meU.id) return bad("you can't delete the account you're signed in as", 400);
          if (target.role === "admin" && store.countAdmins(target.id) === 0) return bad("this is the last admin — you can't delete it", 400);
          store.deleteUser(target.id);
          return json({ ok: true });
        }
      }

      if (p === "/api/sessions" && req.method === "GET") {
        const sums = store.sessionSummaries();
        return json(store.listSessions().map((s) => ({ ...s, summary: sums[s.id] ?? { sev: {}, hyp: 0, confirmed: 0, assets: 0 } })));
      }

      // ---- profiles: preconfigured provider/model + key + MCP ----
      // The key lives in the secrets table, never on the row — list only reports whether
      // one is set (has_key), so the browser never receives it.
      if (p === "/api/profiles" && req.method === "GET") {
        const used = store.profileUsage();
        const rows = store.listProfiles().map((r) => ({ ...r, has_key: store.hasSecret(r.id), sessions: used[r.id] ?? 0, list_price: listPrice(r.base_url, r.model) }));
        return json(rows);
      }
      // Built-in list prices (USD per 1M tokens) by endpoint host and model, for the profile form.
      if (p === "/api/prices" && req.method === "GET") return json({ asOf: PRICES_AS_OF, cnyPerUsd: CNY_PER_USD, hosts: LIST_PRICES });

      // ---- bug-bounty program picker: a cached public directory to pre-fill a session ----
      if (p === "/api/bugbounty/platforms" && req.method === "GET") {
        const meta = Object.fromEntries(store.bbMeta().map((m) => [m.platform, m]));
        return json({
          platforms: bb.PLATFORM_LIST.map((x) => ({
            platform: x.id, label: x.label,
            count: meta[x.id]?.count ?? 0, fetchedAt: meta[x.id]?.fetched_at ?? null,
          })),
        });
      }
      if (p === "/api/bugbounty/programs" && req.method === "GET") {
        const platform = u.searchParams.get("platform") ?? "";
        if (!bb.isPlatform(platform)) return bad("unknown platform");
        // Lazy first-fill: if this platform has never been fetched, pull it now so the
        // very first open works even before the daily job has run.
        if (!store.bbMeta().some((m) => m.platform === platform && m.count > 0)) {
          try { await bb.refresh(platform); } catch { /* serve whatever we have (empty) */ }
        }
        return json(store.queryBBPrograms(platform, pageParams(u)));
      }
      const bbm = p.match(/^\/api\/bugbounty\/programs\/([a-z0-9]+)\/(.+)$/);
      if (bbm && req.method === "GET") {
        const prog = store.getBBProgram(bbm[1]!, decodeURIComponent(bbm[2]!));
        if (!prog) return bad("no such program", 404);
        return json(prog);
      }
      if (p === "/api/bugbounty/refresh" && req.method === "POST") {
        if (!adminOnly()) return bad("only an admin can refresh the program directory", 403);
        const b = await req.json().catch(() => ({})) as any;
        const only = typeof b.platform === "string" && bb.isPlatform(b.platform) ? b.platform : undefined;
        return json({ refreshed: await bb.refresh(only) });
      }
      // Test an endpoint + key + model without saving anything. For an existing profile
      // (profileId) with no key in the body, the stored key is used.
      if (p === "/api/profiles/verify" && req.method === "POST") {
        const b = await req.json().catch(() => ({})) as any;
        const apiKey = b.apiKey || (b.profileId ? store.getSecret(String(b.profileId)) : "") || "";
        const r = await verifyProvider({ baseUrl: String(b.baseUrl ?? ""), apiKey, model: String(b.model ?? "") });
        return json(r);
      }
      // Which models an endpoint offers this key, for the model picker. Same key rules
      // as verify: the key in the body, or the stored one for an existing profile.
      if (p === "/api/profiles/models" && req.method === "POST") {
        const b = await req.json().catch(() => ({})) as any;
        const apiKey = b.apiKey || (b.profileId ? store.getSecret(String(b.profileId)) : "") || "";
        return json(await listModels({ baseUrl: String(b.baseUrl ?? "").trim(), apiKey }));
      }
      if (p === "/api/profiles" && req.method === "POST") {
        const b = await req.json().catch(() => ({})) as any;
        if (!b.name) return bad("profile name is required");
        // When a key is given, the profile must prove it works before it is saved.
        let verifiedAt: number | null = null;
        if (b.apiKey) {
          const r = await verifyProvider({ baseUrl: String(b.baseUrl ?? ""), apiKey: String(b.apiKey), model: String(b.model ?? "") });
          if (!r.ok) return bad(`verification failed — ${r.error}`, 400);
          verifiedAt = Date.now();
        }
        const id = store.createProfile({
          name: b.name, model: b.model ?? "", providerID: "operator-llm",
          providerType: typeof b.providerType === "string" ? b.providerType : "custom",
          baseUrl: b.baseUrl ?? "",
          mcp: normalizeMcp(b.mcp), apiKey: b.apiKey ? String(b.apiKey) : undefined, verifiedAt, price: normalizePrice(b.price),
        });
        return json({ id, verified: verifiedAt != null });
      }
      const pm = p.match(/^\/api\/profiles\/([^/]+)$/);
      if (pm && req.method === "DELETE") { store.deleteProfile(pm[1]!); return json({ ok: true }); }
      // Edit a profile. A blank key keeps the stored one. If the key, endpoint or model
      // changes, the profile has to pass verification again before the change is saved.
      if (pm && req.method === "PUT") {
        const prof = store.getProfile(pm[1]!);
        if (!prof) return bad("no such profile", 404);
        const b = await req.json().catch(() => ({})) as any;
        if (!b.name) return bad("profile name is required");
        const baseUrl = String(b.baseUrl ?? "").trim(), model = String(b.model ?? "").trim();
        const newKey = b.apiKey ? String(b.apiKey) : "";
        const key = newKey || store.getSecret(prof.id) || "";
        let verifiedAt = key ? prof.verified_at : null;
        if (key && (newKey || baseUrl !== prof.base_url || model !== prof.model)) {
          const r = await verifyProvider({ baseUrl, apiKey: key, model });
          if (!r.ok) return bad(`verification failed — ${r.error}`, 400);
          verifiedAt = Date.now();
        }
        store.updateProfile(prof.id, {
          name: String(b.name), model, baseUrl, mcp: normalizeMcp(b.mcp), verifiedAt, price: normalizePrice(b.price),
          providerType: typeof b.providerType === "string" ? b.providerType : prof.provider_type,
        });
        if (newKey) store.setSecret(prof.id, newKey);
        return json({ id: prof.id, verified: verifiedAt != null });
      }

      // ---- log / export for later analysis (dotted paths, matched before the generic router) ----
      const lm = p.match(/^\/api\/sessions\/([^/]+)\/log\.jsonl$/);
      if (lm && req.method === "GET") {
        if (!store.getSession(lm[1]!)) return bad("no such session", 404);
        const file = Bun.file(log.logPath(lm[1]!));
        const body = (await file.exists()) ? file : "";
        return new Response(body, {
          headers: { "content-type": "application/x-ndjson",
                     "content-disposition": `attachment; filename="${lm[1]}.jsonl"` },
        });
      }
      const xm = p.match(/^\/api\/sessions\/([^/]+)\/export\.json$/);
      if (xm && req.method === "GET") {
        if (!store.getSession(xm[1]!)) return bad("no such session", 404);
        return new Response(JSON.stringify(store.exportAll(xm[1]!), null, 2), {
          headers: { "content-type": "application/json",
                     "content-disposition": `attachment; filename="${xm[1]}.json"` },
        });
      }
      // The default download: analytics + logs (+ report/SARIF) bundled into one compressed .zip.
      // JSON/NDJSON exports run to tens of MB raw; deflate takes them to a few. The individual
      // .json/.jsonl/.md/.sarif endpoints above stay for anyone who wants a single raw file.
      const zm = p.match(/^\/api\/sessions\/([^/]+)\/export\.zip$/);
      if (zm && req.method === "GET") {
        const s = store.getSession(zm[1]!);
        if (!s) return bad("no such session", 404);
        const id = zm[1]!;
        const logFile = Bun.file(log.logPath(id));
        const logBytes = (await logFile.exists()) ? new Uint8Array(await logFile.arrayBuffer()) : new Uint8Array(0);
        const findings = store.boardOf(id).findings as any;
        const entries = [
          { name: `${id}/analytics.json`, data: JSON.stringify(store.exportAll(id), null, 2) },
          { name: `${id}/log.jsonl`, data: logBytes },
          { name: `${id}/report.md`, data: exportArtifacts.toReport(s as any, findings) },
          { name: `${id}/findings.sarif`, data: JSON.stringify(exportArtifacts.toSarif(s as any, findings), null, 2) },
        ];
        return new Response(zipSync(entries), {
          headers: { "content-type": "application/zip",
                     "content-disposition": `attachment; filename="${id}.zip"` },
        });
      }
      const sfm = p.match(/^\/api\/sessions\/([^/]+)\/findings\.sarif$/);
      if (sfm && req.method === "GET") {
        const s = store.getSession(sfm[1]!);
        if (!s) return bad("no such session", 404);
        const sarif = exportArtifacts.toSarif(s as any, store.boardOf(sfm[1]!).findings as any);
        return new Response(JSON.stringify(sarif, null, 2), {
          headers: { "content-type": "application/json",
                     "content-disposition": `attachment; filename="${sfm[1]}.sarif"` },
        });
      }
      const rpm = p.match(/^\/api\/sessions\/([^/]+)\/report\.md$/);
      if (rpm && req.method === "GET") {
        const s = store.getSession(rpm[1]!);
        if (!s) return bad("no such session", 404);
        const md = exportArtifacts.toReport(s as any, store.boardOf(rpm[1]!).findings as any);
        return new Response(md, {
          headers: { "content-type": "text/markdown; charset=utf-8",
                     "content-disposition": `attachment; filename="${rpm[1]}.md"` },
        });
      }

      // Screenshot bytes. Only files the recorder registered for this session, and only
      // image types, so a stored path can't be used to read anything else off disk.
      const sm = p.match(/^\/api\/sessions\/([^/]+)\/screenshots\/([^/]+)$/);
      if (sm && req.method === "GET") {
        const shot = store.getScreenshot(sm[1]!, sm[2]!);
        const ext = shot?.path.toLowerCase().match(/\.(png|jpe?g|webp|gif)$/)?.[1];
        if (!shot || !ext) return bad("no such screenshot", 404);
        const file = Bun.file(shot.path);
        if (!(await file.exists())) return bad("screenshot file is gone", 404);
        const type = ext === "jpg" || ext === "jpeg" ? "image/jpeg" : `image/${ext}`;
        return new Response(file, { headers: { "content-type": type, "cache-control": "private, max-age=3600" } });
      }

      if (p === "/api/sessions" && req.method === "POST") {
        const b = await req.json().catch(() => ({})) as any;
        if (!b.title || !b.goalText) return bad("title and goalText are required");
        const rejected = badScopeLines(b.scope ?? []);
        if (rejected.length) return bad(scopeError(rejected));
        const scope = parseScope(b.scope ?? []);
        // A session on a profile stores only the link: the endpoint, model, key and MCP
        // servers are read from the profile at each start (store.sessionEngine). The form
        // may set this session's own endpoint/model; blank, or equal to the profile's,
        // means "the profile's". Without a profile the endpoint and model are the session's.
        const prof = b.profileId ? store.getProfile(String(b.profileId)) : null;
        if (b.profileId && !prof) return bad("that profile no longer exists");
        let baseUrl = String(b.baseUrl ?? "").trim(), model = String(b.model ?? "").trim();
        if (prof && baseUrl === prof.base_url) baseUrl = "";
        if (prof && model === prof.model) model = "";
        const context = typeof b.context === "string" ? b.context.slice(0, 20000) : "";
        const toolOutput = parseToolOutput(b);
        // config_json never stores the API key — only non-secret shape.
        const config = { model, providerID: "operator-llm", baseUrl, context, profileId: prof?.id ?? null, ...(toolOutput ? { toolOutput } : {}) };
        const id = store.createSession({
          title: b.title, goalText: b.goalText, scopeJson: JSON.stringify(scope), configJson: JSON.stringify(config),
        });
        return json({ id });
      }

      const m = p.match(/^\/api\/sessions\/([^/]+)(\/[a-z]+)?$/);
      if (m) {
        const id = m[1]!;
        const sub = m[2]?.slice(1);
        const s = store.getSession(id);
        if (!s) return bad("no such session", 404);

        if (!sub && req.method === "GET") {
          // What it runs on, resolved from the profile now. MCP servers as names and types
          // only (no commands or env); the key only as whether there is one.
          const e = store.sessionEngine(s);
          const engine = { ...e, servers: e.servers.map((x) => ({ name: x.name, type: x.type })), hasKey: !!store.sessionKey(s) };
          const cfgParsed = (() => { try { return JSON.parse(s.config_json || "{}"); } catch { return {}; } })();
          const toolOutput = { default: store.TOOL_OUTPUT_LIMITS, ceiling: store.TOOL_OUTPUT_CEILING, override: cfgParsed.toolOutput ?? null, effective: store.resolveToolOutput(cfgParsed) };
          return json({ session: s, counts: store.counts(id), engine, toolOutput });
        }

        // Delete: stop a live run first, then the rows (they cascade), the log file and the
        // run's workspace. Screenshots normally sit in the workspace; files elsewhere are left alone.
        if (!sub && req.method === "DELETE") {
          if (s.status === "running") { try { const { stop } = await import("./orchestrator.ts"); await stop(id, "deleted"); } catch {} }
          store.deleteSession(id);
          log.remove(id);
          try { rmSync(store.workspaceDir(id), { recursive: true, force: true }); } catch {}
          return json({ ok: true });
        }

        if (sub === "plan" && req.method === "GET") return json(store.planView(id));
        if (sub === "intents" && req.method === "GET") return json({ counts: store.intentCounts(id), frontier: store.frontier(id, 12), all: store.listIntents(id) });
        if (sub === "hypotheses" && req.method === "GET") return json(store.queryHypotheses(id, pageParams(u)));
        if (sub === "findings" && req.method === "GET") return json(store.queryFindings(id, pageParams(u)));
        if (sub === "assets" && req.method === "GET") return json(store.queryAssets(id, pageParams(u)));
        if (sub === "chains" && req.method === "GET") {
          const chains = store.boardOf(id).chains as any[];
          const ids = [...new Set(chains.flatMap((c) => JSON.parse(c.hypothesis_ids_json || "[]") as string[]))];
          return json({ chains, hypotheses: store.hypothesisTitles(id, ids) });
        }
        if (sub === "events" && req.method === "GET") {
          const tail = Number(u.searchParams.get("tail") ?? 0);
          if (tail > 0) return json(store.eventsTail(id, tail));
          const after = Number(u.searchParams.get("after") ?? 0);
          return json(store.eventsSince(id, after, 200));
        }
        // Evidence a finding cites: exchanges by id (?ids=a,b), up to 20 at a time.
        if (sub === "exchanges" && req.method === "GET") {
          const ids = (u.searchParams.get("ids") || "").split(",").map((x) => x.trim()).filter(Boolean).slice(0, 20);
          return json(store.getExchanges(id, ids).map(({ notes_json, ...x }) => ({ ...x, notes: JSON.parse(notes_json || "[]") })));
        }
        if (sub === "screenshots" && req.method === "GET")
          return json(store.listScreenshots(id).map(({ path, ...r }) => ({ ...r, file: path.split("/").pop() })));

        // Run this session on another profile (e.g. its own was deleted). Not mid-run.
        if (sub === "profile" && req.method === "PATCH") {
          if (s.status === "running") return bad("stop the run before changing its profile", 409);
          const b = await req.json().catch(() => ({})) as any;
          const prof = b.profileId ? store.getProfile(String(b.profileId)) : null;
          if (!prof) return bad("no such profile", 404);
          store.setSessionProfile(s, prof.id);
          store.logEvent(id, "profile.change", { profile: prof.name });
          return json({ ok: true });
        }

        if (sub === "scope" && req.method === "PATCH") {
          const b = await req.json().catch(() => ({})) as any;
          const rejected = badScopeLines(b.scope ?? []);
          if (rejected.length) return bad(scopeError(rejected));
          store.setScope(id, JSON.stringify(parseScope(b.scope ?? [])));
          store.logEvent(id, "scope.edit", { scope: b.scope });
          return json({ ok: true });
        }

        // Per-session tool-output cap. Send { toolMaxLines, toolMaxBytes } to set it, or {} / "reset"
        // to clear back to the global default. Not mid-run (the cap is read when the run starts).
        if (sub === "config" && req.method === "PATCH") {
          if (s.status === "running") return bad("stop the run before changing its tool-output cap", 409);
          const b = await req.json().catch(() => ({})) as any;
          const override = b?.reset ? undefined : parseToolOutput(b);
          store.setSessionToolOutput(s, override);
          store.logEvent(id, "config.edit", { toolOutput: override ?? "default" });
          return json({ ok: true, toolOutput: store.resolveToolOutput((() => { try { return JSON.parse(store.getSession(id)!.config_json || "{}"); } catch { return {}; } })()) });
        }

        // demo data generator — local convenience for load testing the UI (no model needed)
        if (sub === "demo" && req.method === "POST") {
          const b = await req.json().catch(() => ({})) as any;
          const n = Math.min(Math.max(Number(b.n ?? 1000), 1), 20000);
          seedDemo(id, n);
          return json({ ok: true, n });
        }

        if (sub === "start" && req.method === "POST") {
          // The agent loop needs a configured model/provider (mostly OpenAI-compatible Chinese
          // endpoints). Wired in src/orchestrator.ts; guarded so the UI runs without a key.
          try {
            const { start } = await import("./orchestrator.ts");
            await start(id);
            return json({ ok: true });
          } catch (e: any) {
            return bad(`cannot start the agent: ${e?.message ?? e}`, 503);
          }
        }
        if (sub === "stop" && req.method === "POST") {
          try { const { stop } = await import("./orchestrator.ts"); await stop(id); } catch {}
          store.setStatus(id, "stopped");
          return json({ ok: true });
        }

        // ---- SSE: cheap live tick (counts + max event id). UI refetches its page. ----
        if (sub === "stream" && req.method === "GET") {
          let timer: ReturnType<typeof setInterval>;
          const stream = new ReadableStream({
            start(ctrl) {
              const enc = new TextEncoder();
              let lastSig = "";
              let quiet = 0;
              const tick = () => {
                const sess = store.getSession(id);
                const lastEvent = store.lastEventId(id); // new activity alone (a tool call) must reach the feed too
                const silentMin = store.quietMinutes(id, lastEvent); // latest event is a long silence → minutes, else 0
                const waiting = store.waitingOn(id, lastEvent);       // the agent ended its turn until these background jobs finish
                const c = store.counts(id);
                const sig = JSON.stringify({ st: sess?.status, cost: sess?.cost_usd, steps: sess?.steps, lastEvent, c });
                if (sig !== lastSig) {
                  lastSig = sig;
                  quiet = 0;
                  ctrl.enqueue(enc.encode(`data: ${JSON.stringify({ session: sess, counts: c, lastEvent, quiet: silentMin, waiting })}\n\n`));
                } else if (++quiet >= 15) {
                  // A comment line every 15s of silence keeps proxies from closing an idle stream.
                  quiet = 0;
                  ctrl.enqueue(enc.encode(`: keep-alive\n\n`));
                }
              };
              tick();
              timer = setInterval(tick, 1000);
            },
            cancel() { clearInterval(timer); },
          });
          return new Response(stream, {
            headers: { "content-type": "text/event-stream", "cache-control": "no-cache", connection: "keep-alive", "x-accel-buffering": "no" },
          });
        }
      }
      return bad("not found", 404);
    } catch (e: any) {
      return bad(`server error: ${e?.message ?? e}`, 500);
    }
  },
});

// Demo generator: realistic spread so the filters/pagination have something to chew on.
function seedDemo(id: string, n: number) {
  const hosts = ["api", "app", "www", "admin", "staging", "dev", "static", "auth", "pay", "cdn"];
  const paths = ["/users", "/orders", "/login", "/search", "/products", "/cart", "/admin", "/graphql", "/upload", "/export"];
  const sevs: store.Severity[] = ["info", "low", "medium", "high", "critical"];
  const stduses: store.HypothesisStatus[] = ["proposed", "testing", "confirmed", "refuted", "abandoned"];
  const assets = Array.from({ length: n }, (_, i) => ({
    kind: "endpoint",
    value: `https://${hosts[i % hosts.length]}.example.com${paths[i % paths.length]}?id=${i}`,
    meta: { status: [200, 301, 403, 500][i % 4] },
  }));
  store.recordAssets(id, assets);
  const hcount = Math.max(5, Math.floor(n / 10));
  const confirmed: string[] = [];
  for (let i = 0; i < hcount; i++) {
    const conf = 25 + ((i * 37) % 70); // spread 25–94 for the confidence meter
    const hid = store.createHypothesis(id, `${["IDOR", "SQLi", "XSS", "SSRF", "Auth bypass"][i % 5]} on ${paths[i % paths.length]}`,
      "auto-seeded demo hypothesis for load testing the list", conf);
    const st = stduses[i % stduses.length]!;
    store.updateHypothesis(hid, st);
    if (st === "confirmed") confirmed.push(hid);
    if (i % 7 === 0) store.recordFinding({ sessionId: id, hypothesisId: hid, severity: sevs[i % sevs.length]!, detail: `demo finding #${i}` });
  }
  if (confirmed.length) {
    store.recordChain({ sessionId: id, hypothesisIds: confirmed.slice(0, 2),
      steps: ["Request /users?id= for another account and get it back (no ownership check)",
              "The returned profile includes fields the caller should not see",
              "The /admin role check accepts what that profile exposes",
              "The admin export becomes reachable from a normal account"],
      impact: "Demo chain: normal account reaches the admin export" });
    store.recordChain({ sessionId: id, hypothesisIds: confirmed.slice(0, 1),
      steps: ["Input on /search?q= is reflected without encoding",
              "The reflection renders in an admin's browser", "Demo step: impact confirmed in the lab"],
      impact: "Demo chain: reflected input reaches an admin view" });
  }
  store.logEvent(id, "demo.seed", { n });
}

console.log(`operator ${VERSION} — http://localhost:${server.port}`);
auth.announce((s) => console.log(s));
bb.startRefreshSchedule(); // fill the bug-bounty directory shortly after boot, then daily
