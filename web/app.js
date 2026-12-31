// operator UI — vanilla, no build step.
// Layout: a sidebar shell around one page. Every list is fetched one server-paginated
// page at a time with a total count, so the DOM never holds more than ~50 rows and the
// page stays quick whether a session has 10 endpoints or 10,000. Nothing opens a modal
// or a browser dialog: details expand in place, edits happen inline.

let authed = false, me = "admin", myRole = "user", sse = null, cur = null;

// ---------------- helpers ----------------
const $ = (id) => document.getElementById(id);
const view = $("view");
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const val = (id) => ($(id)?.value ?? "").trim();
const num = (n) => Number(n || 0).toLocaleString("en-US");
const debounce = (fn, ms = 250) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };
const fmtCost = (u) => { const n = Number(u || 0); return "$" + (n === 0 ? "0.00" : n < 1 ? n.toFixed(4) : n.toFixed(2)); };
const plural = (n, w, ws = w + "s") => `${num(n)} ${n === 1 ? w : ws}`;
const clock = (ts) => new Date(ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const stamp = (ts) => new Date(ts).toLocaleString([], { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
function rel(ts) {
  if (!ts) return "—";
  const s = Math.max(0, (Date.now() - ts) / 1000);
  if (s < 45) return "just now";
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  if (s < 7 * 86400) return `${Math.round(s / 86400)}d ago`;
  return new Date(ts).toLocaleDateString([], { month: "short", day: "numeric" });
}
const json = (method, body) => ({ method, headers: { "content-type": "application/json" }, body: JSON.stringify(body ?? {}) });
const api = async (path, opts) => {
  const r = await fetch(path, opts);
  if (r.status === 401) { authed = false; showLogin(); throw new Error("auth required"); }
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.statusText);
  return r.json();
};
const busy = (btn, on) => { if (btn) { btn.classList.toggle("is-busy", on); btn.disabled = on; } };

const svg = (d) => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;
const I = {
  sessions: svg('<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M8 4v16"/>'),
  plus: svg('<path d="M12 5v14M5 12h14"/>'),
  cpu: svg('<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>'),
  logout: svg('<path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3M10 17l5-5-5-5M15 12H3"/>'),
  search: svg('<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>'),
  play: svg('<path d="M7 5v14l11-7z"/>'),
  stop: svg('<rect x="6" y="6" width="12" height="12" rx="1.5"/>'),
  trash: svg('<path d="M4 7h16M10 11v6M14 11v6M6 7l1 12a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-12M9 7V4h6v3"/>'),
  download: svg('<path d="M12 4v11M7 10l5 5 5-5M5 20h14"/>'),
  target: svg('<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="4"/><circle cx="12" cy="12" r="0.5"/>'),
  route: svg('<circle cx="6" cy="19" r="2"/><circle cx="18" cy="5" r="2"/><path d="M8 19h7a3.5 3.5 0 0 0 0-7H9a3.5 3.5 0 0 1 0-7h7"/>'),
  image: svg('<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="10" r="2"/><path d="m21 16-5-5-9 9"/>'),
  user: svg('<circle cx="12" cy="8" r="4"/><path d="M4 21v-1a6 6 0 0 1 6-6h4a6 6 0 0 1 6 6v1"/>'),
  users: svg('<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20v-1a5 5 0 0 1 5-5h3a5 5 0 0 1 5 5v1"/><path d="M16 4.5a3.5 3.5 0 0 1 0 7M18 20v-1a5 5 0 0 0-3-4.6"/>'),
  key: svg('<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 3l3 3-2.5 2.5"/>'),
};

// long feed lines are clamped; a click shows the whole line
document.addEventListener("click", (e) => { const li = e.target.closest(".feed li.long"); if (li) li.classList.toggle("full"); });
// a screenshot whose file is gone shows a plain placeholder instead of a broken image
document.addEventListener("error", (e) => {
  const img = e.target;
  if (!(img instanceof HTMLImageElement) || !img.closest(".shot, .thumbs")) return;
  const ph = document.createElement("div"); ph.className = "img-missing"; ph.textContent = "Image file not found on the server";
  img.replaceWith(ph);
}, true);

api("/api/version").then((v) => ($("version").textContent = "v" + v.version)).catch(() => {});

// ---------------- shell ----------------
function setShell(on) {
  $("shell").classList.toggle("is-bare", !on);
  if (!on) { $("side-nav").innerHTML = ""; $("side-foot").innerHTML = ""; return; }
  $("side-nav").innerHTML = `
    <div class="nav-h">Workspace</div>
    <a href="#/" data-nav="sessions">${I.sessions}<span>Sessions</span><span class="count" id="nav-count"></span></a>
    <a href="#/new" data-nav="new">${I.plus}<span>New session</span></a>
    <div class="nav-h">Settings</div>
    <a href="#/profiles" data-nav="profiles">${I.cpu}<span>Profiles</span></a>
    <a href="#/skills" data-nav="skills">${I.target}<span>Skills</span></a>
    <a href="#/account" data-nav="account">${I.user}<span>Account</span></a>
    ${myRole === "admin" ? `<a href="#/users" data-nav="users">${I.users}<span>Users</span></a>` : ""}`;
  $("side-foot").innerHTML = `
    <span class="avatar" aria-hidden="true">${esc(me.slice(0, 1).toUpperCase())}</span>
    <div class="who"><b>${esc(me)}</b><span>Signed in${myRole === "admin" ? " · admin" : ""}</span></div>
    <button class="btn btn-ghost btn-sm" id="nav-logout" title="Log out" aria-label="Log out">${I.logout}</button>`;
  $("nav-logout").onclick = async () => { try { await fetch("/api/logout", { method: "POST" }); } catch {} authed = false; showLogin(); };
}
function markNav(key) {
  document.querySelectorAll("#side-nav a").forEach((a) => a.classList.toggle("on", a.dataset.nav === key));
}
function setNavCount(rows) {
  const el = $("nav-count"); if (!el) return;
  const live = rows.filter((s) => s.status === "running").length;
  el.textContent = live ? `${live} live` : rows.length ? num(rows.length) : "";
  el.classList.toggle("live", !!live);
}
function page(cls = "page") { view.className = cls; window.scrollTo(0, 0); }

// ---------------- auth ----------------
function showLogin(msg) {
  if (sse) { sse.close(); sse = null; }
  setShell(false);
  page("");
  view.innerHTML = `
  <div class="login"><div class="login-box">
    <div class="login-brand"><span class="brand-mark" aria-hidden="true"></span> operator</div>
    <form class="card" id="l-form" novalidate><div class="card-body">
      <h1>Sign in</h1>
      <p class="lead-in">Sign in with your operator account. The first admin is seeded from <span class="mono">OPERATOR_USER</span> / <span class="mono">OPERATOR_PASSWORD</span>; more accounts are managed under Users.</p>
      <div class="field"><label class="label" for="l-user">Username</label>
        <input class="input" id="l-user" value="admin" autocomplete="username" autocapitalize="off" spellcheck="false"></div>
      <div class="field"><label class="label" for="l-pass">Password</label>
        <input class="input" id="l-pass" type="password" autocomplete="current-password"></div>
      <button class="btn btn-primary btn-block" id="l-go" type="submit">Sign in</button>
      <p class="note err mt-3" id="l-err" role="alert">${msg ? esc(msg) : ""}</p>
    </div></form>
  </div></div>`;
  $("l-pass").focus();
  $("l-form").onsubmit = async (e) => {
    e.preventDefault();
    const err = $("l-err"), btn = $("l-go"); err.textContent = ""; busy(btn, true);
    try {
      const r = await fetch("/api/login", json("POST", { user: val("l-user"), password: $("l-pass").value }));
      const b = await r.json().catch(() => ({}));
      if (!r.ok) { err.textContent = b.error || "Sign-in failed"; busy(btn, false); $("l-pass").select(); return; }
      authed = true; me = b.user || val("l-user"); myRole = b.role || "user"; setShell(true); route();
    } catch (ex) { err.textContent = ex.message; busy(btn, false); }
  };
}

// ---------------- router ----------------
window.addEventListener("hashchange", () => { if (authed) route(); });
window.addEventListener("DOMContentLoaded", boot);
async function boot() {
  try { const r = await api("/api/me"); me = r.user || me; myRole = r.role || "user"; authed = true; setShell(true); route(); }
  catch { /* 401 already showed the login screen */ }
}
function route() {
  if (sse) { sse.close(); sse = null; }
  const h = location.hash.slice(1) || "/";
  const run = (p) => p.catch((e) => { if (authed) failPage(e); });
  if (h === "/new") return run(newSession());
  if (h === "/profiles") return run(profilesView());
  if (h === "/skills") return run(skillsView());
  if (h === "/account") return run(accountView());
  if (h === "/users") return run(usersView());
  const m = h.match(/^\/s\/([^/?]+)/);
  if (m) return run(sessionView(decodeURIComponent(m[1])));
  return run(listSessions());
}
function failPage(e) {
  page();
  view.innerHTML = `<div class="banner err"><div class="msg"><b>Couldn't load this page.</b> ${esc(e.message)}</div></div>
    <a class="btn" href="#/">Back to sessions</a>`;
}

// ---------------- skills (editable attack playbooks) ----------------
async function skillsView() {
  markNav("skills"); page();
  let editing = null; // id being edited, or null for a new skill
  view.innerHTML = `
  <header class="page-head"><div class="lead">
    <h1 class="page-title">Skills</h1>
    <p class="page-sub">Short, checklist-style attack playbooks the agent loads for a matching stack — so a cheaper model follows a procedure instead of improvising. operator names the matching skill when a target is fingerprinted, and won't let a class be marked clean until its skill is worked. Edits reach runs on their next step.</p>
  </div><div class="head-actions">
    <button class="btn btn-ghost btn-sm" id="sk-export">Export</button>
    <label class="btn btn-ghost btn-sm" for="sk-import">Import</label>
    <input type="file" id="sk-import" accept="application/json" hidden>
    <button class="btn btn-primary btn-sm" id="sk-new">New skill</button>
  </div></header>
  <div class="grid-2">
    <section class="card"><div class="card-head"><h2 class="card-title">Skills <span class="n" id="sk-n"></span></h2></div>
      <div class="list" id="sk-list"></div></section>
    <div class="stack">
      <section class="card hidden" id="sk-form"><div class="card-head"><h2 class="card-title" id="sk-form-title">New skill</h2>
        <button class="btn btn-ghost btn-sm" id="sk-cancel">Cancel</button></div>
        <div class="card-body">
          <div class="field"><label class="label" for="sk-id">ID <span class="opt">— a–z, 0–9, -</span></label>
            <input class="input mono" id="sk-id" placeholder="graphql" autocomplete="off"></div>
          <div class="field"><label class="label" for="sk-title">Title</label>
            <input class="input" id="sk-title" placeholder="GraphQL"></div>
          <div class="field"><label class="label" for="sk-summary">Summary <span class="opt">— one line</span></label>
            <input class="input" id="sk-summary" placeholder="Introspection → mutations → field authz → impact."></div>
          <div class="field"><label class="label" for="sk-match">Triggers <span class="opt">— comma-separated fingerprints matched against a target's tech</span></label>
            <input class="input mono" id="sk-match" placeholder="graphql, /graphql, apollo, hasura"></div>
          <div class="field"><span class="label">Classes it deepens</span>
            <div class="chips" id="sk-classes">${PLAN_APP.map(([k, label]) => `<label class="chip-check"><input type="checkbox" value="${k}"> ${esc(label)}</label>`).join("")}</div></div>
          <div class="field"><label class="label" for="sk-body">Checklist</label>
            <textarea class="textarea mono" id="sk-body" rows="10" placeholder="[ ] step one&#10;[ ] step two&#10;→ ESCALATE & RECORD: turn it into real access, record the finding + chain."></textarea>
            <p class="help">Keep it short — a checklist, ending in a <b>→ escalate &amp; record</b> step that pushes to real impact.</p></div>
          <label class="check mt-2"><input type="checkbox" id="sk-enabled" checked> Enabled</label>
          <div class="banner err hidden mt-2" id="sk-err"></div>
          <div class="form-actions"><button class="btn btn-primary" id="sk-save">Save skill</button></div>
        </div></section>
      <section class="card"><div class="card-head"><h2 class="card-title">Requested by the agent <span class="n" id="sk-miss-n"></span></h2></div>
        <div class="card-body"><p class="help">Skills the agent asked for that don't exist yet — an evidence-backed backlog from real runs. Add one to fill the gap.</p>
          <div id="sk-missing"></div></div></section>
    </div>
  </div>`;

  const classBoxes = () => [...document.querySelectorAll("#sk-classes input:checked")].map((b) => b.value);
  const setClasses = (cls) => document.querySelectorAll("#sk-classes input").forEach((b) => { b.checked = (cls || []).includes(b.value); });

  function openForm(s) {
    editing = s?.id ?? null;
    $("sk-form").classList.remove("hidden");
    $("sk-form-title").textContent = s ? `Edit "${s.id}"${s.builtin ? " (built-in)" : ""}` : "New skill";
    $("sk-id").value = s?.id ?? ""; $("sk-id").disabled = !!s;
    $("sk-title").value = s?.title ?? ""; $("sk-summary").value = s?.summary ?? "";
    $("sk-match").value = (s?.match ?? []).join(", "); setClasses(s?.classes);
    $("sk-body").value = s?.body ?? ""; $("sk-enabled").checked = s ? s.enabled !== false : true;
    $("sk-err").classList.add("hidden");
    $("sk-form").scrollIntoView({ behavior: "smooth", block: "nearest" });
  }
  function closeForm() { editing = null; $("sk-form").classList.add("hidden"); }

  async function save(btn) {
    const skill = {
      id: val("sk-id").toLowerCase(), title: val("sk-title"), summary: val("sk-summary"),
      match: val("sk-match").split(",").map((x) => x.trim().toLowerCase()).filter(Boolean),
      classes: classBoxes(), body: $("sk-body").value, enabled: $("sk-enabled").checked,
    };
    busy(btn, true);
    try { await api("/api/skills", json("POST", skill)); closeForm(); await load(); }
    catch (e) { const el = $("sk-err"); el.textContent = e.message; el.classList.remove("hidden"); }
    finally { busy(btn, false); }
  }

  function skillCard(s) {
    return `<div class="list-row sk-row ${s.enabled ? "" : "off"}" data-id="${esc(s.id)}">
      <div class="lr-main">
        <div class="lr-title"><span class="skill-chip">${esc(s.id)}</span> <b>${esc(s.title)}</b>
          ${s.builtin ? `<span class="tag-mini">built-in</span>` : ""}${s.enabled ? "" : `<span class="tag-mini off">off</span>`}</div>
        <div class="lr-sub">${esc(s.summary || "")}</div>
        <div class="lr-sub muted">triggers: ${(s.match || []).map((m) => `<span class="mono">${esc(m)}</span>`).join(", ") || "—"}</div>
      </div>
      <div class="lr-actions">
        <button class="btn btn-ghost btn-sm" data-act="toggle">${s.enabled ? "Disable" : "Enable"}</button>
        <button class="btn btn-ghost btn-sm" data-act="edit">Edit</button>
        <button class="btn btn-ghost btn-sm danger" data-act="del">Delete</button>
      </div></div>`;
  }

  let skills = [];
  async function load() {
    const d = await api("/api/skills");
    skills = d.skills || [];
    $("sk-n").textContent = skills.length;
    $("sk-list").innerHTML = skills.map(skillCard).join("") || `<p class="muted" style="padding:16px">No skills yet.</p>`;
    const miss = d.missing || [];
    $("sk-miss-n").textContent = miss.length || "";
    $("sk-missing").innerHTML = miss.length
      ? miss.map((m) => `<div class="miss-row"><span class="mono">${esc(m.query)}</span><span class="miss-count">${m.count}×</span>
          <button class="btn btn-ghost btn-sm" data-make="${esc(m.query)}">Create</button></div>`).join("")
      : `<p class="muted">Nothing requested yet.</p>`;
  }

  $("sk-new").onclick = () => openForm(null);
  $("sk-cancel").onclick = closeForm;
  $("sk-save").onclick = (e) => save(e.currentTarget);
  $("sk-export").onclick = () => {
    const blob = new Blob([JSON.stringify({ skills }, null, 2)], { type: "application/json" });
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob);
    a.download = "operator-skills.json"; a.click(); URL.revokeObjectURL(a.href);
  };
  $("sk-import").onchange = async (e) => {
    const f = e.target.files?.[0]; if (!f) return;
    try {
      const parsed = JSON.parse(await f.text());
      const r = await api("/api/skills/import", json("POST", { skills: parsed.skills || parsed }));
      await load();
      alert(`Imported ${r.imported.length} skill(s).${r.errors.length ? `\nSkipped:\n${r.errors.join("\n")}` : ""}`);
    } catch (err) { alert("Import failed: " + err.message); }
    e.target.value = "";
  };
  $("sk-list").onclick = async (e) => {
    const row = e.target.closest(".sk-row"); const act = e.target.closest("[data-act]")?.dataset.act;
    if (!row || !act) return;
    const id = row.dataset.id; const s = skills.find((x) => x.id === id);
    if (act === "edit") openForm(s);
    else if (act === "toggle") { await api(`/api/skills/${id}`, json("PATCH", { enabled: !s.enabled })); await load(); }
    else if (act === "del") { if (confirm(`Delete skill "${id}"?`)) { await api(`/api/skills/${id}`, { method: "DELETE" }); if (editing === id) closeForm(); await load(); } }
  };
  $("sk-missing").onclick = (e) => {
    const q = e.target.closest("[data-make]")?.dataset.make; if (!q) return;
    openForm(null); $("sk-id").value = q.toLowerCase().replace(/[^a-z0-9-]/g, "-").slice(0, 32); $("sk-match").value = q.toLowerCase(); $("sk-title").focus();
  };
  await load();
}

// ---------------- sessions dashboard ----------------
const SESSION_STATUSES = ["running", "configuring", "done", "stopped", "error", "killed"];
const sevSum = (sev, keys = ["critical", "high", "medium", "low", "info"]) => keys.reduce((a, k) => a + (sev?.[k] || 0), 0);
function sevCounts(sev) {
  const cell = (cls, k) => {
    const n = sev?.[k] || 0;
    return `<span class="${n ? cls : "zero"}" title="${num(n)} ${k}">${n ? num(n) : "–"}</span>`;
  };
  return `<span class="sevcounts" aria-label="critical, high, medium, low">${cell("c", "critical")}${cell("h", "high")}${cell("m", "medium")}${cell("l", "low")}</span>`;
}
const statusPill = (s) => `<span class="pill st-${esc(s)}"><span class="dot"></span>${esc(s)}</span>`;
const sevPill = (s) => `<span class="pill sq sev-${esc(s)}">${esc(s)}</span>`;
// How the proving exchange behaved when operator replayed it after the finding was filed.
const retestPill = (t) => {
  const s = String(t || ""); const low = s.toLowerCase();
  const k = low.startsWith("reproduced") ? "ok" : low.startsWith("not reproduced") ? "bad" : "skip";
  return `<span class="pill sq retest-${k}">${esc(s)}</span>`;
};
// The oracle verdict from replaying the finding's proving request: verified / not verified / unverified.
const verifyStatus = (verify_json) => {
  if (!verify_json) return "unverified";
  try { return JSON.parse(verify_json).status || "unverified"; } catch { return "unverified"; }
};
const verifyPill = (verify_json) => {
  const s = verifyStatus(verify_json);
  const k = s === "verified" ? "ok" : s === "refuted" ? "bad" : "skip";
  const label = s === "verified" ? "✓ verified" : s === "refuted" ? "✗ not verified" : "unverified";
  return `<span class="pill sq retest-${k}" title="oracle replay verdict">${label}</span>`;
};

function sessionTotals(rows) {
  const live = rows.filter((s) => s.status === "running").length;
  const sev = {}; let spend = 0, tokens = 0, hyp = 0, confirmed = 0;
  for (const s of rows) {
    for (const [k, n] of Object.entries(s.summary?.sev || {})) sev[k] = (sev[k] || 0) + n;
    spend += s.cost_usd || 0; tokens += (s.tokens_in || 0) + (s.tokens_out || 0);
    hyp += s.summary?.hyp || 0; confirmed += s.summary?.confirmed || 0;
  }
  return `
      <div class="kpi ${live ? "live" : ""}"><div class="kpi-label">Running now</div>
        <div class="kpi-value">${num(live)}</div><div class="kpi-foot">of ${plural(rows.length, "session")}</div></div>
      <div class="kpi"><div class="kpi-label">Findings</div>
        <div class="kpi-value">${num(sevSum(sev))}</div><div class="kpi-foot">${sevCounts(sev)}</div></div>
      <div class="kpi"><div class="kpi-label">Confirmed hypotheses</div>
        <div class="kpi-value">${num(confirmed)}</div><div class="kpi-foot">of ${num(hyp)} raised</div></div>
      <div class="kpi"><div class="kpi-label">Spend to date</div>
        <div class="kpi-value">${fmtCost(spend)}</div><div class="kpi-foot">${num(tokens)} tokens</div></div>`;
}
let listTimer = null;
let listNote = ""; // shown once on the list (e.g. after a delete)
async function listSessions() {
  markNav("sessions"); page();
  clearInterval(listTimer);
  let rows = await api("/api/sessions");
  setNavCount(rows);
  const note = listNote; listNote = "";
  view.innerHTML = `
    <header class="page-head">
      <div class="lead"><h1 class="page-title">Sessions</h1>
        <p class="page-sub">Each session is one engagement: a goal, a scope, and an agent working it.</p></div>
      <div class="actions"><a class="btn btn-primary" href="#/new">${I.plus} New session</a></div>
    </header>
    ${note ? `<div id="list-note"><div class="banner ok" role="status"><div class="msg">${note}</div><button class="x" aria-label="Dismiss">×</button></div></div>` : ""}
    ${rows.length ? `
    <section class="kpis" aria-label="Totals" id="s-kpis">${sessionTotals(rows)}</section>
    <div class="toolbar">
      <label class="search">${I.search}<input class="input" id="s-q" placeholder="Search sessions" aria-label="Search sessions"></label>
      <div class="seg" id="s-seg" role="group" aria-label="Filter by status"></div>
      <div class="sortgrp show-sm">
        <label class="help" for="s-sort" style="margin:0">Sort by</label>
        <div class="select is-small"><select id="s-sort"></select></div>
        <button class="btn btn-sm" id="s-dir"></button>
      </div>
    </div>
    <section class="card"><div class="tbl-wrap"><table class="tbl resp">
      <thead id="s-head"></thead><tbody id="s-rows"></tbody></table></div></section>`
    : emptyState(I.target, "No sessions yet",
        "A session points the agent at a target. Give it a goal and a scope; it raises hypotheses, tests them, and records what it proves.",
        `<a class="btn btn-primary" href="#/new">${I.plus} New session</a>`)}`;
  const ln = $("list-note"); if (ln) ln.querySelector(".x").onclick = () => ln.remove();
  if (!rows.length) return;

  const st = { q: "", status: "", sort: "created", dir: "desc" };
  const present = () => SESSION_STATUSES.filter((s) => rows.some((r) => r.status === s));
  const cols = [
    { k: "title", h: "Session", label: "Name", dir: "asc", v: (s) => s.title.toLowerCase() },
    { k: "status", h: "Status", dir: "asc", v: (s) => SESSION_STATUSES.indexOf(s.status) },
    { k: "findings", h: "Findings", dir: "desc", v: (s) => { const x = s.summary?.sev || {}; return (x.critical || 0) * 1e9 + (x.high || 0) * 1e6 + (x.medium || 0) * 1e3 + (x.low || 0); } },
    { k: "hyp", h: "Confirmed", dir: "desc", v: (s) => s.summary?.confirmed || 0, right: true },
    { k: "spend", h: "Spend", dir: "desc", v: (s) => s.cost_usd || 0, right: true },
    { k: "created", h: "Created", dir: "desc", v: (s) => s.created_at, right: true },
  ];
  const paintSeg = () => {
    const seg = [["", "All", rows.length], ...present().map((s) => [s, s[0].toUpperCase() + s.slice(1), rows.filter((r) => r.status === s).length])];
    $("s-seg").innerHTML = seg.map(([v, label, n]) => `<button class="${st.status === v ? "on" : ""}" data-v="${v}">${label}<span class="n">${num(n)}</span></button>`).join("");
    $("s-seg").querySelectorAll("button").forEach((b) => (b.onclick = () => { st.status = b.dataset.v; paintSeg(); paint(); }));
  };
  // On phones the header row is hidden (rows become cards), so a small Sort by control
  // stands in for it. Both drive the same state and are repainted together.
  const sortBy = (k) => {
    const c = cols.find((x) => x.k === k);
    if (st.sort === c.k) st.dir = st.dir === "asc" ? "desc" : "asc"; else { st.sort = c.k; st.dir = c.dir; }
    paintHead(); paint();
  };
  const paintSort = () => {
    $("s-sort").value = st.sort;
    const d = $("s-dir"); d.textContent = st.dir === "asc" ? "↑" : "↓";
    d.title = d.ariaLabel = st.dir === "asc" ? "Ascending — tap for descending" : "Descending — tap for ascending";
  };
  $("s-sort").innerHTML = cols.map((c) => `<option value="${c.k}">${c.label || c.h}</option>`).join("");
  $("s-sort").onchange = (e) => sortBy(e.target.value);
  $("s-dir").onclick = () => sortBy(st.sort);
  const paintHead = () => {
    paintSort();
    $("s-head").innerHTML = `<tr>${cols.map((c) => `<th class="sortable ${st.sort === c.k ? "sorted" : ""} ${c.right ? "right" : ""}" data-k="${c.k}">${c.h}<span class="arr">${st.sort === c.k ? (st.dir === "asc" ? "↑" : "↓") : "↕"}</span></th>`).join("")}</tr>`;
    $("s-head").querySelectorAll("th").forEach((th) => (th.onclick = () => sortBy(th.dataset.k)));
  };
  const paint = () => {
    const q = st.q.toLowerCase();
    const col = cols.find((c) => c.k === st.sort);
    const list = rows.filter((s) => (!st.status || s.status === st.status) && (!q || (s.title + " " + s.goal_text).toLowerCase().includes(q)))
      .sort((a, b) => { const x = col.v(a), y = col.v(b); return (x < y ? -1 : x > y ? 1 : 0) * (st.dir === "asc" ? 1 : -1); });
    $("s-rows").innerHTML = list.map((s) => `
      <tr class="row" data-id="${esc(s.id)}" tabindex="0">
        <td class="title-cell"><span class="clamp2" title="${esc(s.title)}">${esc(s.title)}</span>
          <span class="sub break">${esc(s.goal_text.slice(0, 120))}</span></td>
        <td>${statusPill(s.status)}</td>
        <td>${sevCounts(s.summary?.sev)}</td>
        <td class="right num" data-l="Confirmed">${num(s.summary?.confirmed)}<span class="muted"> / ${num(s.summary?.hyp)}</span></td>
        <td class="right num" data-l="Spend">${!s.cost_usd && (s.tokens_in || s.tokens_out)
          ? `<span class="muted" title="${esc(num((s.tokens_in || 0) + (s.tokens_out || 0)))} tokens; no price set on the profile">—</span>` : fmtCost(s.cost_usd)}</td>
        <td class="right nowrap muted" data-l="Created" title="${esc(stamp(s.created_at))}">${rel(s.created_at)}</td>
      </tr>`).join("") || `<tr><td colspan="6" class="has-text-centered muted" style="padding:32px">No session matches.</td></tr>`;
    $("s-rows").querySelectorAll("tr.row").forEach((tr) => {
      tr.onclick = () => (location.hash = "#/s/" + encodeURIComponent(tr.dataset.id));
      tr.onkeydown = (e) => { if (e.key === "Enter") tr.onclick(); };
    });
  };
  $("s-q").oninput = debounce((e) => { st.q = e.target.value.trim(); paint(); }, 120);
  paintSeg(); paintHead(); paint();

  // Keep the list current while it's open: status, findings and spend move as runs go.
  let last = JSON.stringify(rows);
  listTimer = setInterval(async () => {
    if (!$("s-rows")) { clearInterval(listTimer); return; } // left the page
    if (document.hidden) return;
    try {
      const next = await api("/api/sessions");
      const sig = JSON.stringify(next);
      if (sig === last || !$("s-rows")) return;
      last = sig; rows = next;
      setNavCount(rows);
      $("s-kpis").innerHTML = sessionTotals(rows);
      paintSeg(); paint();
    } catch { /* offline for a moment; try again next tick */ }
  }, 5000);
}
function emptyState(icon, title, text, action = "") {
  return `<div class="card"><div class="empty"><div class="ico">${icon}</div><h3>${esc(title)}</h3><p>${text}</p>${action}</div></div>`;
}

// ---------------- new session ----------------
async function newSession() {
  markNav("new"); page("page narrow");
  const profiles = await api("/api/profiles").catch(() => []);
  view.innerHTML = `
  <header class="page-head"><div class="lead">
    <div class="crumbs"><a href="#/">Sessions</a><span>/</span><span>New</span></div>
    <h1 class="page-title">New session</h1>
    <p class="page-sub">Pick a model, point it at a target, and hand over anything it should know.</p>
  </div></header>

  <div class="stack">
  <section class="card step-card">
    <div class="card-head"><span class="step-no">1</span><h2 class="card-title">Model</h2></div>
    <div class="card-body">
      ${profiles.length ? "" : `<div class="banner info"><div class="msg"><b>No model profiles yet.</b> A profile holds the endpoint, API key and model, checked against the live endpoint. <a href="#/profiles">Create one</a>, or fill in the endpoint below and rely on <span class="mono">OPERATOR_PROVIDER_KEY</span>.</div></div>`}
      <div class="field"><label class="label" for="f-profile">Profile</label>
        <div class="is-flex" style="gap:8px">
          <div class="select is-fullwidth"><select id="f-profile">
            <option value="">${profiles.length ? "Choose a profile…" : "No profiles"}</option>
            ${profiles.map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join("")}
          </select></div>
          <a class="btn" href="#/profiles">Manage</a>
        </div>
        <p class="help" id="f-prof-sum">${PROF_SUM_EMPTY}</p>
      </div>
      <details id="f-override" ${profiles.length ? "" : "open"}>
        <summary>A different endpoint or model for this session</summary>
        <div class="field-row mt-3">
          <div class="field"><label class="label" for="f-base">Endpoint</label>
            <input class="input mono" id="f-base" placeholder="${BASE_PH}"></div>
          <div class="field"><label class="label" for="f-model">Model</label>
            <input class="input mono" id="f-model" placeholder="${MODEL_PH}"></div>
        </div>
        <p class="help" id="f-ov-help">${OV_HELP_NONE}</p>
      </details>
    </div>
  </section>

  <section class="card step-card">
    <div class="card-head"><span class="step-no">2</span><h2 class="card-title">Target</h2></div>
    <div class="card-body">
      <div class="bb-trigger">
        <button type="button" class="btn btn-sm" id="bb-open">${I.search} Start from a bug bounty program</button>
        <span class="help">Pull a real program's scope and rules from HackerOne, Bugcrowd, Intigriti or YesWeHack.</span>
      </div>
      <div id="bb-panel"></div>
      <div class="field"><label class="label" for="f-title">Title</label>
        <input class="input" id="f-title" placeholder="acme external"></div>
      <div class="field"><label class="label" for="f-goal">Goal</label>
        <textarea class="textarea" id="f-goal" rows="2" placeholder="Find and chain vulnerabilities in the in-scope apps."></textarea></div>
      <div class="field"><label class="label" for="f-scope">Scope <span class="opt">— the assets it may touch, one per line</span></label>
        <textarea class="textarea mono" id="f-scope" rows="5" placeholder="example.com&#10;*.example.com&#10;10.10.11.5&#10;10.0.0.0/24"></textarea>
        <p class="help"><span class="mono">example.com</span> is that one host. <span class="mono">*.example.com</span> is every subdomain under it, but not <span class="mono">example.com</span> itself, so list both if you want both. IPs, CIDR ranges and URLs work too. The agent treats this list as a hard rule; what goes on it is up to you.</p></div>
    </div>
  </section>

  <section class="card step-card">
    <div class="card-head"><span class="step-no">3</span><h2 class="card-title">Context <span class="n">optional</span></h2></div>
    <div class="card-body">
      <div class="field"><label class="label" for="f-context">Notes for the agent</label>
        <textarea class="textarea" id="f-context" rows="4" placeholder="Test accounts, roles, known endpoints, what to avoid…"></textarea>
        <p class="help">Sent to the agent at the start of the run. Up to 20,000 characters.</p></div>
      <div class="field"><span class="label">Tool-output cap <span class="opt">— per command result kept in the model's context; blank = default</span></span>
        <div class="dual-in">
          <div class="unit-in"><input class="input" id="f-tool-lines" type="number" min="20" max="2000" placeholder="200"><span>lines</span></div>
          <div class="unit-in"><input class="input" id="f-tool-kb" type="number" min="2" max="50" placeholder="12"><span>KB</span></div>
        </div>
        <p class="help">Smaller = leaner context, less detail per command — opencode keeps the head and tail. Full HTTP evidence is kept regardless. Changeable later in Run configuration.</p></div>
    </div>
  </section>

  </div>

  <div class="form-actions">
    <p class="note err" id="f-err" role="alert"></p>
    <a class="btn btn-ghost" href="#/">Cancel</a>
    <button class="btn btn-primary" id="f-go">${I.play} Create and start</button>
  </div>`;
  // Pre-fill the goal with the last one used (or a sensible default), so a repeat run
  // doesn't mean retyping it. It's editable, and the placeholder still shows when cleared.
  $("f-goal").value = savedGoal() || DEFAULT_GOAL;
  const pick = () => {
    const p = profiles.find((x) => x.id === $("f-profile").value);
    const sum = $("f-prof-sum");
    $("f-base").placeholder = p?.base_url || BASE_PH;
    $("f-model").placeholder = p?.model || MODEL_PH;
    $("f-ov-help").textContent = p ? OV_HELP_PROFILE : OV_HELP_NONE;
    if (!p) { sum.innerHTML = PROF_SUM_EMPTY; return; }
    const servers = JSON.parse(p.mcp_json || "[]");
    sum.innerHTML = `<span class="mono">${esc(p.model || "no model")}</span> · <span class="mono">${esc(p.base_url || "no endpoint")}</span> · `
      + (p.has_key ? "key set" : `<span style="color:var(--c-med)">no key</span>`) + " · "
      + (p.verified_at ? `<span style="color:var(--c-ok)">verified ${rel(p.verified_at)}</span>` : `<span style="color:var(--c-med)">not verified</span>`)
      + "<br>MCP servers: " + (servers.length ? servers.map((m) => `<span class="mono">${esc(m.name)}</span>`).join(", ") : "none besides the recorder")
      + `<br>The session reads all of this from the profile each time it starts. <a href="#/profiles">Edit the profile</a> to change it.`;
  };
  $("f-profile").onchange = pick;
  if (profiles.length === 1) { $("f-profile").value = profiles[0].id; pick(); }
  bbState = { platform: null, platforms: [], q: "", offset: 0, limit: 25, total: 0 };
  $("bb-open").onclick = openBugbounty;
  $("f-go").onclick = async () => {
    const err = $("f-err"); err.textContent = "";
    const scope = val("f-scope").split("\n").map((x) => x.trim()).filter(Boolean);
    const miss = [!val("f-title") && "a title", !val("f-goal") && "a goal", !scope.length && "at least one scope entry"].filter(Boolean);
    if (miss.length) { err.textContent = "Add " + miss.join(", ") + "."; return; }
    const btn = $("f-go"); busy(btn, true);
    try {
      const tl = Number(val("f-tool-lines")), tk = Number(val("f-tool-kb"));
      const { id } = await api("/api/sessions", json("POST", {
        title: val("f-title"), goalText: val("f-goal"), scope,
        profileId: val("f-profile") || undefined, context: $("f-context").value,
        baseUrl: val("f-base"), model: val("f-model"),
        toolMaxLines: tl > 0 ? tl : undefined, toolMaxBytes: tk > 0 ? Math.round(tk * 1024) : undefined,
      }));
      rememberGoal(val("f-goal")); // so the next New session pre-fills this goal
      // Start right away. If the start fails (bad key, model gone, ...) the session still
      // exists; its page opens with the reason and a Start button to try again.
      try { await api(`/api/sessions/${encodeURIComponent(id)}/start`, { method: "POST" }); }
      catch (e) { startError = { id, html: `<b>Created, but the agent didn't start.</b> ${esc(startReason(e))}` }; }
      location.hash = "#/s/" + encodeURIComponent(id);
    } catch (e) { err.textContent = e.message; busy(btn, false); }
  };
}

// ---------------- bug bounty program picker (inline in the New-session Target card) ----------------
// Reads the cached public directory (see src/bugbounty.ts). "Fit" is how much of a program's
// scope operator can actually drive. Importing fills Title, Scope (the testable assets only) and
// Notes (the program link, rules and the OUT-OF-SCOPE list, so the run honors it).
let bbState = { platform: null, platforms: [], q: "", offset: 0, limit: 25, total: 0 };
const BB_KIND_WORD = { host: "host", wildcard: "subdomains", url: "URL", cidr: "IP range", domain: "host" };

async function openBugbounty() {
  const panel = $("bb-panel");
  if (panel.dataset.open === "1") { panel.innerHTML = ""; panel.dataset.open = ""; return; }
  panel.dataset.open = "1";
  panel.innerHTML = `<div class="bb-wrap"><div class="bb-head"><b>Bug bounty programs</b><span class="spacer"></span>
    <button type="button" class="btn btn-sm btn-ghost" id="bb-close">Close</button></div>
    <div class="bb-body" id="bb-body"><p class="muted">Loading platforms…</p></div></div>`;
  $("bb-close").onclick = () => { panel.innerHTML = ""; panel.dataset.open = ""; };
  try {
    const r = await api("/api/bugbounty/platforms");
    bbState.platforms = r.platforms || [];
    bbState.platform = (bbState.platforms.find((p) => p.count > 0) || bbState.platforms[0] || {}).platform || null;
    bbState.q = ""; bbState.offset = 0;
    renderBBPlatforms();
  } catch (e) { const b = $("bb-body"); if (b) b.innerHTML = `<p class="note err">${esc(e.message)}</p>`; }
}

function renderBBPlatforms() {
  const body = $("bb-body"); if (!body) return;
  const segs = bbState.platforms.map((p) =>
    `<button type="button" data-p="${esc(p.platform)}" class="${p.platform === bbState.platform ? "on" : ""}">${esc(p.label)} <span class="n">${num(p.count)}</span></button>`).join("");
  body.innerHTML = `<div class="seg bb-platforms">${segs}</div>
    <p class="help" id="bb-updated"></p>
    <div class="field mt-2"><input class="input" id="bb-q" placeholder="Search programs by name…" value="${esc(bbState.q)}" autocomplete="off"></div>
    <div id="bb-results"><p class="muted">Pick a platform above.</p></div>`;
  body.querySelectorAll(".bb-platforms button").forEach((b) => (b.onclick = () => {
    bbState.platform = b.dataset.p; bbState.q = ""; bbState.offset = 0; renderBBPlatforms();
  }));
  $("bb-q").oninput = debounce((e) => { bbState.q = e.target.value.trim(); bbState.offset = 0; loadBBPrograms(); });
  if (bbState.platform) loadBBPrograms();
}

async function loadBBPrograms() {
  const box = $("bb-results"); if (!box) return;
  const sel = bbState.platforms.find((p) => p.platform === bbState.platform);
  const up = $("bb-updated");
  if (up && sel) up.innerHTML = `${num(sel.count)} programs · updated ${rel(sel.fetchedAt)}. <b>Fit</b> = how much of the scope operator can drive (web, API, IP). Best-fit first.`;
  box.innerHTML = `<p class="muted">Loading…</p>`;
  try {
    const qs = new URLSearchParams({ platform: bbState.platform, limit: bbState.limit, offset: bbState.offset });
    if (bbState.q) qs.set("q", bbState.q);
    const r = await api("/api/bugbounty/programs?" + qs);
    bbState.total = r.total;
    if (!r.rows.length) { box.innerHTML = `<p class="muted">No programs${bbState.q ? ` match “${esc(bbState.q)}”` : " cached yet"}.</p>`; return; }
    const from = r.total ? r.offset + 1 : 0, to = Math.min(r.offset + r.limit, r.total);
    box.innerHTML = `<div class="bb-list">${r.rows.map(bbRow).join("")}</div>
      <div class="bb-pager"><span>${from}–${to} of ${num(r.total)}</span>
        <button type="button" class="btn btn-sm" id="bb-prev" ${r.offset <= 0 ? "disabled" : ""}>Prev</button>
        <button type="button" class="btn btn-sm" id="bb-next" ${to >= r.total ? "disabled" : ""}>Next</button></div>`;
    box.querySelectorAll(".bb-row").forEach((el) => (el.onclick = () => showBBProgram(el.dataset.pid)));
    $("bb-prev").onclick = () => { bbState.offset = Math.max(0, bbState.offset - bbState.limit); loadBBPrograms(); };
    $("bb-next").onclick = () => { bbState.offset += bbState.limit; loadBBPrograms(); };
  } catch (e) { box.innerHTML = `<p class="note err">${esc(e.message)}</p>`; }
}

function bbRow(p) {
  const pay = p.bounties ? (p.max_payout ? `$${num(p.max_payout)}` : "bounty") : "VDP";
  return `<button type="button" class="bb-row" data-pid="${esc(p.pid)}">
    <span class="nm">${esc(p.name)}</span>
    <span class="pill fit-${esc(p.fit_label)}">${esc(p.fit_label)} fit</span>
    <span class="meta">${num(p.web_assets)}/${num(p.total_assets)} web</span>
    <span class="meta">${esc(pay)}</span></button>`;
}

async function showBBProgram(pid) {
  const box = $("bb-results"); if (!box) return;
  box.innerHTML = `<p class="muted">Loading program…</p>`;
  try {
    const d = await api(`/api/bugbounty/programs/${encodeURIComponent(bbState.platform)}/${encodeURIComponent(pid)}`);
    renderBBDetail(d);
  } catch (e) { box.innerHTML = `<p class="note err">${esc(e.message)}</p>`; }
}

function renderBBDetail(d) {
  const box = $("bb-results"); if (!box) return;
  const inScope = d.inScope || [];
  const testable = inScope.filter((a) => a.kind);
  const untestable = inScope.filter((a) => !a.kind);
  const oos = d.outOfScope || [];
  const scopeHtml = testable.length
    ? testable.map((a) => `<div>${esc(a.value)} <span class="muted">${esc(BB_KIND_WORD[a.kind] || a.kind)}</span></div>`).join("")
    : `<div class="muted">No web/IP targets operator can drive.</div>`;
  const oosHtml = oos.length ? oos.map((o) => `<div class="oos">− ${esc(o)}</div>`).join("") : `<div class="muted">None listed.</div>`;
  const reward = d.bounties ? (d.max_payout ? `up to $${num(d.max_payout)}` : "offers bounties") : "disclosure only (VDP)";
  box.innerHTML = `<div class="bb-detail">
    <button type="button" class="btn btn-sm btn-ghost" id="bb-back">← All programs</button>
    <h3 class="bb-title">${esc(d.name)} <span class="pill fit-${esc(d.fit_label)}">${esc(d.fit_label)} fit</span></h3>
    <p class="help">${d.url ? `<a href="${esc(d.url)}" target="_blank" rel="noopener noreferrer">${esc(d.url)}</a> · ` : ""}${reward} · ${num(testable.length)} testable of ${num(d.total_assets)} assets${d.truncated ? ` (+${num(d.truncated)} more not shown)` : ""}</p>
    ${d.fit_label === "low" ? `<div class="banner info"><div class="msg">Operator can drive little of this program (it's mostly mobile/binary/other assets). You can still import what it can test.</div></div>` : ""}
    <div class="bb-sect"><h4>In scope — operator can test (${num(testable.length)})</h4><div class="bb-scope">${scopeHtml}</div></div>
    ${untestable.length ? `<div class="bb-sect"><h4>In scope — not importable (${num(untestable.length)})</h4><div class="bb-scope muted">${untestable.slice(0, 40).map((a) => `<div>${esc(a.raw)} <span>(${esc(a.type)})</span></div>`).join("")}</div></div>` : ""}
    <div class="bb-sect"><h4>Out of scope (${num(oos.length)})</h4><div class="bb-scope">${oosHtml}</div></div>
    ${d.rules ? `<div class="bb-sect"><h4>Program notes</h4><div class="bb-rules">${esc(d.rules)}</div></div>` : ""}
    <div class="form-actions bb-actions">
      <span class="help">Fills Title, Goal, Scope and Notes below — then just Create and start.</span>
      <span class="spacer"></span>
      <button type="button" class="btn btn-primary" id="bb-add" ${testable.length ? "" : "disabled"}>${I.download} Use this program — fill the form</button>
    </div></div>`;
  $("bb-back").onclick = loadBBPrograms;
  const add = $("bb-add"); if (add) add.onclick = () => applyBBProgram(d, testable);
}

function buildBBContext(d, label, untestable) {
  const L = [`Bug bounty program: ${d.name} (${label})`];
  if (d.url) L.push(`Program page: ${d.url}`);
  L.push(`Reward: ${d.bounties ? (d.max_payout ? `bounties up to $${num(d.max_payout)}` : "offers bounties") : "disclosure only (VDP)"}`);
  L.push("");
  L.push("This is an authorized bug bounty program. Stay strictly within the in-scope targets in Scope, and follow the program policy on the page above.");
  if ((d.outOfScope || []).length) { L.push("", "OUT OF SCOPE — do NOT test:"); for (const o of d.outOfScope.slice(0, 80)) L.push(`  - ${o}`); }
  if (untestable.length) L.push("", `The program also lists ${untestable.length} asset(s) operator can't drive (mobile apps, source, hardware, binaries); they are not part of this run's scope.`);
  if (d.rules) L.push("", "Program notes:", d.rules);
  return L.join("\n").slice(0, 19000);
}

function applyBBProgram(d, testable) {
  const sel = bbState.platforms.find((p) => p.platform === bbState.platform);
  const label = sel ? sel.label : bbState.platform;
  const titleEl = $("f-title"), goalEl = $("f-goal"), scopeEl = $("f-scope"), ctxEl = $("f-context");
  if (!titleEl || !scopeEl || !ctxEl) return; // form not mounted — nothing to fill
  if (!val("f-title")) titleEl.value = `${d.name} — ${label}`.slice(0, 120);
  // Goal: set a program-specific one unless the user has typed their own (don't clobber it).
  const g = (goalEl?.value || "").trim();
  if (goalEl && (!g || g === DEFAULT_GOAL.trim() || g === (savedGoal() || "").trim()))
    goalEl.value = `Find and prove exploitable vulnerabilities across the in-scope assets of ${d.name}.`;
  // Scope: merge the program's testable assets into whatever is already there, de-duped.
  const existing = val("f-scope").split("\n").map((s) => s.trim()).filter(Boolean);
  const set = new Set(existing), added = [];
  for (const a of testable) if (!set.has(a.value)) { set.add(a.value); added.push(a.value); }
  scopeEl.value = existing.concat(added).join("\n");
  // Notes: program link, rules and out-of-scope, kept ahead of anything the user already wrote.
  const ctx = buildBBContext(d, label, (d.inScope || []).filter((a) => !a.kind));
  const cur = ctxEl.value.trim();
  ctxEl.value = cur ? ctx + "\n\n---\n\n" + cur : ctx;
  // Fire input events so anything listening (and the browser's own undo/validation) sees the change.
  for (const el of [titleEl, goalEl, scopeEl, ctxEl]) el && el.dispatchEvent(new Event("input", { bubbles: true }));
  const panel = $("bb-panel");
  panel.dataset.open = "";
  panel.innerHTML = `<div class="banner ok"><div class="msg"><b>Imported ${esc(d.name)}.</b> Filled Goal, ${num(added.length)} Scope entr${added.length === 1 ? "y" : "ies"}, and the Notes (program link, rules, out-of-scope) below — review, then Create and start.
    <button type="button" class="btn btn-sm btn-ghost" id="bb-reopen">Pick another</button></div></div>`;
  $("bb-reopen").onclick = openBugbounty;
  // Make the fill visible: bring the Scope field into view and flash the fields that changed, so
  // it's obvious the form below was populated (the scope list can be long and sit off-screen).
  scopeEl.scrollIntoView({ behavior: "smooth", block: "center" });
  for (const el of [scopeEl, ctxEl]) { el.classList.remove("flash"); void el.offsetWidth; el.classList.add("flash"); }
}

const PROF_SUM_EMPTY = "The profile brings the endpoint, model, key and MCP servers. The key never reaches the browser.";
const BASE_PH = "https://api.deepseek.com/v1", MODEL_PH = "deepseek-flash";
const OV_HELP_PROFILE = "Leave blank to use the profile's. Anything you type here is fixed for this session and wins over the profile, even after you edit the profile.";
const OV_HELP_NONE = "Without a profile, fill in both. The key then comes from OPERATOR_PROVIDER_KEY on the server.";
// The goal field is pre-filled with the last goal used (or this default), so a repeat run
// doesn't mean retyping it. Stored per-browser; failures to read/write are ignored.
const DEFAULT_GOAL = "Find and chain vulnerabilities in the in-scope apps.";
const savedGoal = () => { try { return localStorage.getItem("operator.goal") || ""; } catch { return ""; } };
const rememberGoal = (g) => { try { if (g) localStorage.setItem("operator.goal", g); } catch { /* storage blocked */ } };

// A small repeatable editor for a profile's custom MCP servers. Each row is a name, a type (local command / remote url) and one value;
// .get() returns the structured array the API expects, .set() loads one in.
function mcpEditor(mountId) {
  const mount = $(mountId);
  mount.innerHTML = `<div class="mcp-rows"></div>
    <button type="button" class="btn btn-sm" id="${mountId}-add">${I.plus} Add MCP server</button>`;
  const rowsEl = mount.querySelector(".mcp-rows");
  const ph = (t) => (t === "remote" ? "https://mcp.example.com/sse" : "bunx my-mcp-server --flag");
  const addRow = (m = {}) => {
    const remote = m.type === "remote";
    const row = document.createElement("div");
    row.className = "mcp-row";
    row.innerHTML = `
      <input class="input is-small mcp-name" placeholder="name" aria-label="MCP server name" value="${esc(m.name || "")}">
      <div class="select is-small"><select class="mcp-type" aria-label="MCP server type">
        <option value="local" ${remote ? "" : "selected"}>local · command</option>
        <option value="remote" ${remote ? "selected" : ""}>remote · url</option>
      </select></div>
      <input class="input is-small mono mcp-val" aria-label="MCP command or URL" value="${esc(remote ? (m.url || "") : [].concat(m.command || []).join(" "))}" placeholder="${ph(remote ? "remote" : "local")}">
      <button type="button" class="btn btn-ghost btn-sm mcp-del" aria-label="Remove this server" title="Remove">✕</button>`;
    row.querySelector(".mcp-del").onclick = () => row.remove();
    row.querySelector(".mcp-type").onchange = (e) => (row.querySelector(".mcp-val").placeholder = ph(e.target.value));
    rowsEl.appendChild(row);
  };
  $(`${mountId}-add`).onclick = () => addRow();
  return {
    set(list) { rowsEl.innerHTML = ""; (list || []).forEach(addRow); },
    get() {
      return [...rowsEl.querySelectorAll(".mcp-row")].map((r) => {
        const name = r.querySelector(".mcp-name").value.trim();
        const type = r.querySelector(".mcp-type").value;
        const v = r.querySelector(".mcp-val").value.trim();
        if (!name || !v) return null;
        return type === "remote" ? { name, type: "remote", url: v } : { name, type: "local", command: v };
      }).filter(Boolean);
    },
  };
}

// ---------------- profiles: preconfigure once, pick at session start ----------------
// A profile is a provider endpoint + key + model. Picking a provider type prefills the
// URL. The key is verified against the live endpoint before the profile is saved, and
// is stored server-side only (the list reports has_key, never the value).
// Provider presets. The model lists are as of December 2026, and providers rename
// and retire models every few months: "List models" on the profile form asks the
// endpoint itself, which is always current. First model is the preset's default.
const QWEN_MODELS = [
  ["qwen-plus", "always the latest Plus · balanced"], ["qwen-max", "always the latest Max · strongest"],
  ["qwen-flash", "always the latest Flash · cheapest"], ["qwen3.8-max", "Qwen3.8 Max"], ["qwen3.7-plus", "Qwen3.7 Plus"],
  ["qwen3.8-flash", "Qwen3.8 Flash"],
];
const GLM_MODELS = [
  ["glm-5.4", "flagship · 1M context"], ["glm-5.3", "1M context"], ["glm-5.3-flash", "fast, cheap"],
  ["glm-5.3-flashx", "faster Flash"], ["glm-5.2", "previous generation"],
];
const KIMI_MODELS = [
  ["kimi-k3.1-pro", "flagship"], ["kimi-k3.1-pro-highspeed", "faster, about twice the price"],
  ["kimi-k3", "previous flagship · 1M context"],
];
const PROVIDERS = [
  { id: "custom",    label: "OpenAI-compatible (custom)",      base: "", models: [] },
  { id: "litellm",   label: "LiteLLM proxy",                   base: "http://localhost:4000/v1", models: [] },
  { id: "bedrock",   label: "Amazon Bedrock (Claude)",         base: "https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1",
    models: [["global.anthropic.claude-opus-5-5", "Opus 5.5 · most capable"], ["global.anthropic.claude-sonnet-5-5", "Sonnet 5.5 · balanced"],
             ["global.anthropic.claude-haiku-5-5", "Haiku 5.5 · fast, cheap"], ["global.anthropic.claude-sonnet-4-6", "Sonnet 4.6 · previous"],
             ["global.anthropic.claude-haiku-4-5", "Haiku 4.5 · previous"]] },
  { id: "deepseek",  label: "DeepSeek",                        base: "https://api.deepseek.com/v1",
    models: [["deepseek-flash", "V4.1 Flash · fast, cheap"],
             ["deepseek-v4-pro", "V4 Pro · stronger reasoning, 1M context, ~3–4× the price"]] },
  { id: "qwen",      label: "Qwen · DashScope (China)",        base: "https://dashscope.aliyuncs.com/compatible-mode/v1", models: QWEN_MODELS },
  { id: "qwen-intl", label: "Qwen · DashScope (International)", base: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1", models: QWEN_MODELS },
  { id: "glm",       label: "GLM · BigModel (China)",          base: "https://open.bigmodel.cn/api/paas/v4", models: GLM_MODELS },
  { id: "glm-intl",  label: "GLM · Z.ai (International)",      base: "https://api.z.ai/api/paas/v4", models: GLM_MODELS },
  { id: "kimi",      label: "Kimi · Moonshot (China)",         base: "https://api.moonshot.cn/v1", models: KIMI_MODELS },
  { id: "kimi-intl", label: "Kimi · Moonshot (Global)",        base: "https://api.moonshot.ai/v1", models: KIMI_MODELS },
].map((pv) => ({ ...pv, model: pv.models[0]?.[0] ?? "" }));
const presetOf = (id) => PROVIDERS.find((p) => p.id === id);
const priceLabel = (pj) => {
  let v = pj; try { if (typeof pj === "string") v = JSON.parse(pj || "{}"); } catch { return ""; }
  return v && Number.isFinite(v.input) && Number.isFinite(v.output) ? `$${v.input} / $${v.output} per 1M` : "";
};
// Built-in list prices by endpoint host and model (served by /api/prices), loaded once.
let listPrices = null;
const loadListPrices = () => (listPrices ??= api("/api/prices").catch(() => ({ hosts: {} })));
const hostOf = (u) => { try { return new URL(u).hostname.toLowerCase(); } catch { return ""; } };
// Mirror of src/prices.ts: Bedrock is reached under many region hosts, and its model carries a
// geo/provider prefix and version suffix, so both are normalised before the price lookup.
const priceHostKey = (h) => (/^bedrock-(runtime|mantle)\./.test(h) && (/\.amazonaws\.com$/.test(h) || /\.api\.aws$/.test(h))) ? "bedrock" : h;
const bedrockModelKey = (m) => String(m || "").trim().toLowerCase()
  .replace(/^(us|eu|apac|us-gov|global)\./, "").replace(/^anthropic\./, "")
  .replace(/:\d+$/, "").replace(/-v\d+$/, "").replace(/-\d{8}$/, "");
const listPriceFor = (lp, base, model) => {
  const key = priceHostKey(hostOf(base));
  const t = lp?.hosts?.[key];
  if (!t) return null;
  const m = key === "bedrock" ? bedrockModelKey(model) : String(model || "").trim().toLowerCase();
  const pr = t.models?.[m];
  return pr ? { ...pr, label: t.label, note: t.note } : null;
};
const providerLabel = (id) => PROVIDERS.find((p) => p.id === id)?.label || id || "custom";

async function profilesView() {
  markNav("profiles"); page();
  view.innerHTML = `
  <header class="page-head"><div class="lead">
    <h1 class="page-title">Model profiles</h1>
    <p class="page-sub">An endpoint, an API key, a model and MCP servers, checked against the live endpoint. Sessions read their profile each time they start, so an edit here reaches them on their next run.</p>
  </div></header>
  <div class="grid-2">
    <section class="card"><div class="card-head"><h2 class="card-title">Saved profiles <span class="n" id="prof-n"></span></h2></div>
      <div class="list" id="prof-list"></div></section>
    <section class="card" id="p-form"><div class="card-head"><h2 class="card-title" id="p-form-title">New profile</h2>
      <button class="btn btn-ghost btn-sm hidden" id="p-cancel">Cancel edit</button></div>
      <div class="card-body">
        <div class="field"><label class="label" for="p-name">Name</label>
          <input class="input" id="p-name" placeholder="DeepSeek · flash"></div>
        <div class="field"><label class="label" for="p-type">Provider</label>
          <div class="select is-fullwidth"><select id="p-type">
            ${PROVIDERS.map((pv) => `<option value="${pv.id}">${esc(pv.label)}</option>`).join("")}
          </select></div></div>
        <div class="field"><label class="label" for="p-base">Endpoint URL <span class="opt">— OpenAI-compatible base</span></label>
          <input class="input mono" id="p-base" placeholder="https://api.deepseek.com/v1"></div>
        <div class="field"><label class="label" for="p-key">API key</label>
          <input class="input mono" id="p-key" type="password" placeholder="sk-…" autocomplete="off">
          <p class="help">Stored on the server only. Saving checks it against the endpoint first.</p></div>
        <div class="field"><div class="label-row"><label class="label" for="p-model">Model</label>
            <button type="button" class="btn btn-ghost btn-sm" id="p-list">List models</button></div>
          <input class="input mono" id="p-model" list="p-models" placeholder="deepseek-flash" autocomplete="off">
          <datalist id="p-models"></datalist>
          <div class="chips mt-2" id="p-chips"></div></div>
        <div class="field"><span class="label">Price <span class="opt">— USD per 1M tokens, only to override the list price</span></span>
          <div class="price-row">
            <label><span class="help">Input</span><input class="input mono" id="p-pin" inputmode="decimal" aria-label="Input price per 1M tokens"></label>
            <label><span class="help">Output</span><input class="input mono" id="p-pout" inputmode="decimal" aria-label="Output price per 1M tokens"></label>
            <label><span class="help">Cached input</span><input class="input mono" id="p-pcache" inputmode="decimal" aria-label="Cached input price per 1M tokens"></label>
          </div></div>
        <div class="field"><span class="label">MCP servers <span class="opt">— optional</span></span>
          <div id="p-mcp"></div>
          <p class="help mt-2">Extra tools for every session on this profile. <b>local</b> runs a command (e.g. <span class="mono">bunx my-mcp-server</span>); <b>remote</b> is a URL. The recorder is always attached.</p></div>
        <div class="form-actions">
          <p class="note busy" id="p-note" role="status"></p>
          <button class="btn" id="p-test">Test connection</button>
          <button class="btn btn-primary" id="p-save">Verify &amp; save</button>
        </div>
      </div></section>
  </div>`;
  const mcp = mcpEditor("p-mcp");
  const note = $("p-note");
  const setNote = (cls, msg) => { note.className = "note " + cls; note.textContent = msg; };
  // Model suggestions: the preset's list as chips (and in the field's dropdown), until
  // "List models" replaces the dropdown with what the endpoint really offers.
  let live = null; // model ids the endpoint reported, or null
  const paintModels = () => {
    const pv = presetOf($("p-type").value);
    const preset = pv?.models ?? [];
    $("p-chips").innerHTML = preset.map(([id, note]) => {
      const off = live && !live.includes(id);
      return `<button type="button" class="chip${off ? " off" : ""}" data-m="${esc(id)}" title="${esc(off ? "not offered by this endpoint for this key" : note)}"><span class="mono">${esc(id)}</span><span class="muted">${esc(note)}</span></button>`;
    }).join("");
    $("p-chips").querySelectorAll(".chip").forEach((c) => (c.onclick = () => {
      $("p-model").value = c.dataset.m;
      setPrice(null);
    }));
    $("p-models").innerHTML = (live ?? preset.map(([id]) => id)).map((id) => `<option value="${esc(id)}"></option>`).join("");
  };
  // The list price for what the form says now, shown silently as the fields' placeholders;
  // leaving a field empty uses it, so the spend meter shows dollars without any setup.
  const paintPrice = async () => {
    const lp = await loadListPrices();
    const pr = listPriceFor(lp, val("p-base"), val("p-model"));
    $("p-pin").placeholder = pr ? String(pr.input) : "";
    $("p-pout").placeholder = pr ? String(pr.output) : "";
    $("p-pcache").placeholder = pr?.cacheRead != null ? String(pr.cacheRead) : "";
  };
  const setPrice = (pr) => {
    $("p-pin").value = pr?.input ?? ""; $("p-pout").value = pr?.output ?? ""; $("p-pcache").value = pr?.cacheRead ?? "";
    paintPrice();
  };
  $("p-type").onchange = () => {
    const pv = presetOf($("p-type").value); if (!pv) return;
    $("p-base").value = pv.base; $("p-model").value = pv.model;
    setPrice(null);
    live = null; paintModels();
  };
  $("p-base").oninput = () => { if (live) { live = null; paintModels(); } paintPrice(); };
  $("p-model").addEventListener("input", paintPrice);
  ["p-pin", "p-pout", "p-pcache"].forEach((id) => $(id).addEventListener("input", paintPrice));
  paintModels(); paintPrice();
  const paint = (rows) => {
    $("prof-n").textContent = rows.length ? num(rows.length) : "";
    const list = $("prof-list");
    list.innerHTML = rows.length ? rows.map((p) => {
      const servers = JSON.parse(p.mcp_json || "[]");
      return `<div class="item" data-id="${esc(p.id)}"><div class="card-body">
        <div class="is-flex is-justify-content-space-between" style="gap:12px;align-items:flex-start;flex-wrap:wrap">
          <div style="min-width:0;flex:1 1 220px">
            <div class="item-title">${esc(p.name)}</div>
            <div class="item-peek">${esc(providerLabel(p.provider_type))} · <span class="mono">${esc(p.model) || "no model"}</span>${servers.length ? ` · ${plural(servers.length, "MCP server")}` : ""}${p.sessions ? ` · used by ${plural(p.sessions, "session")}` : ""}${priceLabel(p.price_json) ? ` · ${priceLabel(p.price_json)}` : p.list_price ? ` · <span title="List price; set your own on the profile to override">${priceLabel(p.list_price)} (list)</span>` : ""}</div>
            <div class="item-peek mono">${esc(p.base_url) || "no endpoint"}</div>
            <div class="pills mt-2">
              ${p.has_key ? `<span class="pill">key set</span>` : `<span class="pill st-stopped">no key</span>`}
              ${p.verified_at ? `<span class="pill ok" title="${esc(stamp(p.verified_at))}">verified ${rel(p.verified_at)}</span>` : `<span class="pill st-stopped">not verified</span>`}
            </div>
          </div>
          <div class="actions" style="flex:none">
            <button class="btn btn-sm edit">Edit</button>
            <button class="btn btn-sm retest" ${p.has_key ? "" : "disabled title='No stored key to test'"}>Test</button>
            <button class="btn btn-sm btn-ghost del">Delete</button>
          </div>
        </div>
        <p class="note mt-2 row-note" role="status"></p>
      </div></div>`;
    }).join("") : `<div class="empty"><div class="ico">${I.cpu}</div><h3>No profiles yet</h3><p>Add your first model with the form. DeepSeek, Qwen, GLM and Kimi are prefilled; any OpenAI-compatible endpoint works.</p></div>`;
    list.querySelectorAll(".item").forEach((item) => {
      const p = rows.find((r) => r.id === item.dataset.id);
      const rn = item.querySelector(".row-note");
      const rowNote = (cls, msg) => { rn.className = "note mt-2 row-note " + cls; rn.textContent = msg; };
      item.querySelector(".edit").onclick = () => fillForm(p);
      item.querySelector(".retest").onclick = async (e) => {
        const btn = e.currentTarget;
        busy(btn, true); rowNote("busy", "Testing the stored key…");
        try {
          const r = await api("/api/profiles/verify", json("POST", { profileId: p.id, baseUrl: p.base_url, model: p.model }));
          rowNote(r.ok ? "ok" : "err", r.ok ? `Works — ${r.detail || "the model answered"}` : `Failed — ${r.error}`);
        } catch (ex) { rowNote("err", ex.message); }
        busy(btn, false);
      };
      // delete asks for confirmation inline: the buttons turn into Delete profile / Keep
      item.querySelector(".del").onclick = (e) => {
        const box = e.currentTarget.parentElement;
        box.innerHTML = `<button class="btn btn-sm btn-danger confirm">Delete profile</button><button class="btn btn-sm btn-ghost keep">Keep</button>`;
        if (p.sessions) rowNote("err", p.sessions === 1
          ? "1 session runs on this profile. It won't start again until you pick another profile for it."
          : `${num(p.sessions)} sessions run on this profile. They won't start again until you pick another profile for them.`);
        box.querySelector(".keep").onclick = () => paint(rows);
        box.querySelector(".confirm").onclick = async (ev) => {
          const btn = ev.currentTarget; busy(btn, true);
          try { await api(`/api/profiles/${encodeURIComponent(p.id)}`, { method: "DELETE" }); paint(await api("/api/profiles")); }
          catch (ex) { rowNote("err", ex.message); busy(btn, false); }
        };
      };
    });
  };
  paint(await api("/api/profiles").catch(() => []));

  // One form for both: empty for a new profile, or loaded with a saved one to edit it.
  let editing = null;
  const KEY_PH = "sk-…";
  const fillForm = (p) => {
    editing = p;
    $("p-form-title").textContent = "Edit " + p.name;
    $("p-cancel").classList.remove("hidden");
    $("p-name").value = p.name; $("p-type").value = p.provider_type || "custom";
    $("p-base").value = p.base_url || ""; $("p-model").value = p.model || "";
    $("p-key").value = ""; $("p-key").placeholder = p.has_key ? "Leave blank to keep the stored key" : KEY_PH;
    mcp.set(JSON.parse(p.mcp_json || "[]"));
    let pr = null; try { pr = JSON.parse(p.price_json || "{}"); } catch {}
    setPrice(pr);
    live = null; paintModels();
    setNote("", "");
    $("p-form").scrollIntoView({ block: "start", behavior: "smooth" });
    $("p-name").focus({ preventScroll: true });
  };
  const resetForm = () => {
    editing = null;
    $("p-form-title").textContent = "New profile";
    $("p-cancel").classList.add("hidden");
    ["p-name", "p-base", "p-key", "p-model"].forEach((id) => ($(id).value = ""));
    $("p-key").placeholder = KEY_PH; $("p-type").value = "custom"; mcp.set([]); setPrice(null);
    live = null; paintModels();
  };
  $("p-list").onclick = async () => {
    const v = formVals(), btn = $("p-list");
    const stored = !v.apiKey && editing?.has_key;
    if (!v.baseUrl || !(v.apiKey || stored)) return setNote("err", "Fill in the endpoint URL and API key to list its models.");
    busy(btn, true); setNote("busy", "Asking the endpoint for its models…");
    try {
      const r = await api("/api/profiles/models", json("POST", { baseUrl: v.baseUrl, apiKey: v.apiKey || undefined, profileId: stored ? editing.id : undefined }));
      if (r.ok) { live = r.models; paintModels(); setNote("ok", `Found ${plural(r.models.length, "model")}.`); }
      else setNote("err", `Couldn't list models — ${r.error}`);
    } catch (e) { setNote("err", e.message); }
    busy(btn, false);
  };
  $("p-cancel").onclick = () => { resetForm(); setNote("", ""); };

  const formVals = () => ({
    name: val("p-name"), providerType: $("p-type").value, baseUrl: val("p-base"),
    apiKey: $("p-key").value.trim(), model: val("p-model"), mcp: mcp.get(),
    price: priceVals(),
  });
  // Typing one number overrides just that one: the fields left empty keep the list price
  // (shown as their placeholder). All empty = no override, the list price is used.
  const priceVals = () => {
    const ids = ["p-pin", "p-pout", "p-pcache"];
    if (ids.every((id) => val(id) === "")) return { input: "", output: "", cacheRead: "" };
    const [input, output, cacheRead] = ids.map((id) => val(id) || $(id).placeholder || "");
    return { input, output, cacheRead };
  };
  $("p-test").onclick = async () => {
    const v = formVals(), btn = $("p-test");
    const stored = !v.apiKey && editing?.has_key;
    if (!v.baseUrl || !(v.apiKey || stored)) return setNote("err", "Fill in the endpoint URL and API key to test.");
    busy(btn, true); setNote("busy", "Testing…");
    try {
      const r = await api("/api/profiles/verify", json("POST", { baseUrl: v.baseUrl, apiKey: v.apiKey || undefined, profileId: stored ? editing.id : undefined, model: v.model }));
      setNote(r.ok ? "ok" : "err", r.ok ? `Works — ${r.detail || "the model answered"}` : `Failed — ${r.error}`);
    } catch (e) { setNote("err", e.message); }
    busy(btn, false);
  };
  $("p-save").onclick = async () => {
    const v = formVals(), btn = $("p-save");
    if (!v.name) return setNote("err", "Give the profile a name.");
    busy(btn, true); setNote("busy", v.apiKey || editing ? "Verifying and saving…" : "Saving…");
    try {
      const was = editing;
      const r = was
        ? await api(`/api/profiles/${encodeURIComponent(was.id)}`, json("PUT", v))
        : await api("/api/profiles", json("POST", v));
      resetForm();
      setNote("ok", was ? `Saved ${v.name}${r.verified ? "" : " (add a key to verify it)"}. Sessions on it use the change from their next start.`
        : (r.verified ? "Saved and verified." : "Saved. Add a key to verify it."));
      paint(await api("/api/profiles"));
    } catch (e) { setNote("err", e.message); }
    busy(btn, false);
  };
}

// ---------------- session workspace ----------------
const TABS = [
  ["overview", "Overview", null],
  ["plan", "Plan", (c) => c.targets],
  ["findings", "Findings", (c) => c.findings],
  ["hypotheses", "Hypotheses", (c) => c.hypotheses],
  ["paths", "Attack paths", (c) => c.chains],
  ["endpoints", "Endpoints", (c) => c.assets],
  ["evidence", "Evidence", (c) => c.screenshots],
  ["activity", "Activity", null],
];
let liveRefresh = () => {};
let startError = null; // a failed autostart from New session, shown once on the session page
// The server says "cannot start the agent: <why>"; the banner already says that part.
const startReason = (e) => { const m = String(e.message || e).replace(/^cannot start the agent:\s*/i, ""); return m.charAt(0).toUpperCase() + m.slice(1); };

async function sessionView(id) {
  page();
  const tab = new URLSearchParams(location.hash.split("?")[1] || "").get("tab") || "overview";
  const { session, counts, engine, toolOutput } = await api(`/api/sessions/${encodeURIComponent(id)}`);
  markNav("sessions");
  cur = { id, session, counts, engine, toolOutput, tab: TABS.some(([k]) => k === tab) ? tab : "overview", opts: {}, shots: null };
  view.innerHTML = `
    <header class="page-head">
      <div class="lead">
        <div class="crumbs"><a href="#/">Sessions</a><span>/</span><span class="clip" style="max-width:40ch">${esc(session.title)}</span></div>
        <h1 class="page-title"><span id="s-title">${esc(session.title)}</span> <span id="s-status"></span></h1>
        <div class="page-sub" id="s-sub"></div>
      </div>
      <div class="actions" id="run-btns"></div>
    </header>
    <div id="banner"></div>
    <div id="quiet-bar"></div>
    <div id="demo-bar"></div>
    <div id="del-bar"></div>
    <section class="kpis six" id="kpis" aria-label="Session totals"></section>
    <nav class="tabbar" id="tabs" aria-label="Session sections"></nav>
    <div id="tab-body"></div>`;
  paintHeader(); paintKpis(); paintTabs(); renderTab();
  if (startError?.id === id) { banner("err", startError.html); startError = null; }
  if (session.status === "error" && session.error)
    banner("err", `<b>The last run failed.</b> ${esc(session.error)}`);

  sse = new EventSource(`/api/sessions/${encodeURIComponent(id)}/stream`);
  sse.onmessage = (ev) => {
    const d = JSON.parse(ev.data);
    if (!cur || cur.id !== id) return;
    const was = cur.session.status;
    cur.session = d.session; cur.counts = d.counts;
    paintHeader(); paintKpis(); paintTabs();
    if (was !== d.session.status) paintProfileRow();
    if (was !== "error" && d.session.status === "error" && d.session.error) banner("err", `<b>The run stopped with an error.</b> ${esc(d.session.error)}`);
    paintQuiet(d.quiet, d.waiting);
    liveRefresh();
  };
}

function paintHeader() {
  const s = cur.session;
  $("s-status").innerHTML = statusPill(s.status);
  const model = cur.engine?.model;
  const scope = JSON.parse(s.scope_json || "[]");
  $("s-sub").innerHTML = [
    model ? `<span class="mono">${esc(model)}</span>` : `<span class="muted">no model set</span>`,
    `<span>${plural(scope.length, "target")} in scope</span>`,
    `<span title="${esc(stamp(s.created_at))}">created ${rel(s.created_at)}</span>`,
  ].join(`<span class="sep" aria-hidden="true">·</span>`);
  const el = $("run-btns");
  const running = s.status === "running";
  const key = running ? "run" : "idle:" + s.status;
  if (el.dataset.key === key) return; // don't rebuild (and reset) buttons on every live tick
  el.dataset.key = key;
  const del = `<button class="btn btn-ghost" id="b-del" title="Delete this session" aria-label="Delete session">${I.trash}<span class="hide-sm">Delete</span></button>`;
  el.innerHTML = running
    ? `${del}<button class="btn btn-danger" id="b-stop">${I.stop} Stop</button>`
    : `${del}<button class="btn btn-ghost" id="b-demo" title="Load demo data to try the UI at scale">Demo data</button>
       <button class="btn btn-primary" id="b-start">${I.play} ${s.status === "configuring" ? "Start" : "Run again"}</button>`;
  $("b-del").onclick = () => toggleDeleteBar();
  const stop = $("b-stop");
  if (stop) stop.onclick = async () => {
    busy(stop, true);
    try { await api(`/api/sessions/${cur.id}/stop`, { method: "POST" }); } catch (e) { banner("err", `<b>Couldn't stop the run.</b> ${esc(e.message)}`); busy(stop, false); }
  };
  const start = $("b-start");
  if (start) start.onclick = async () => {
    busy(start, true); clearBanner();
    try { await api(`/api/sessions/${cur.id}/start`, { method: "POST" }); }
    catch (e) { banner("err", `<b>Couldn't start the agent.</b> ${esc(startReason(e))}`); busy(start, false); }
  };
  const demo = $("b-demo");
  if (demo) demo.onclick = () => toggleDemoBar();
}
// Delete asks right here, under the header, and says what goes with the session.
function toggleDeleteBar() {
  const el = $("del-bar");
  if (el.innerHTML) { el.innerHTML = ""; return; }
  const c = cur.counts || {}, s = cur.session;
  const what = [[c.findings, "finding"], [c.hypotheses, "hypothesis", "hypotheses"], [c.chains, "attack path"],
    [c.screenshots, "screenshot"], [c.assets, "endpoint"]].filter(([n]) => n > 0).map(([n, one, many]) => plural(n, one, many))
    .concat("the activity log and the run's working files").join(", ");
  el.innerHTML = `<div class="inline-bar danger" role="group" aria-label="Confirm delete">
    <span class="muted"><b>Delete “${esc(s.title)}”?</b> ${s.status === "running" ? "The run is stopped first. " : ""}This removes ${esc(what)}. It can't be undone; export first if you want a copy.</span>
    <button class="btn btn-sm btn-danger" id="del-go">${I.trash} Delete session</button>
    <button class="btn btn-sm btn-ghost" id="del-x">Keep</button></div>`;
  $("del-x").onclick = () => (el.innerHTML = "");
  $("del-x").focus();
  $("del-go").onclick = async () => {
    busy($("del-go"), true);
    try {
      await api(`/api/sessions/${encodeURIComponent(cur.id)}`, { method: "DELETE" });
      listNote = `Deleted “${esc(s.title)}”.`;
      location.hash = "#/";
    } catch (e) { el.innerHTML = ""; banner("err", `<b>Couldn't delete the session.</b> ${esc(e.message)}`); }
  };
}

// Shown while the latest thing in the run is a long silence from the agent, or the agent
// waiting for its background jobs.
function paintQuiet(minutes, waiting) {
  const el = $("quiet-bar"); if (!el) return;
  const jobs = Array.isArray(waiting) ? waiting : [];
  const on = (minutes > 0 || jobs.length > 0) && cur?.session?.status === "running";
  if (!on) { el.innerHTML = ""; delete el.dataset.m; return; }
  const sig = `${minutes}|${jobs.join("\n")}`;
  if (el.dataset.m === sig && el.innerHTML) return;
  el.dataset.m = sig;
  if (jobs.length) {
    el.innerHTML = `<div class="banner info" role="status"><div class="msg"><b>Waiting for ${jobs.length === 1 ? "a background job" : `${num(jobs.length)} background jobs`} to finish${minutes > 0 ? ` (${num(minutes)}+ minutes so far)` : ""}.</b>
      The agent picks up again by itself as soon as ${jobs.length === 1 ? "it ends" : "they end"}. Stop ends the run now and cancels ${jobs.length === 1 ? "it" : "them"}.
      ${jobs.map((j) => `<div class="mono job">${esc(j)}</div>`).join("")}</div></div>`;
    return;
  }
  el.innerHTML = `<div class="banner warn" role="status"><div class="msg"><b>No word from the agent for ${num(minutes)} minutes.</b>
    Usually the model provider is slow or not answering. The engine gives up on a silent model call after 15 minutes and
    retries it up to 4 times, then the run ends with an error. Press Stop if you'd rather not wait.</div></div>`;
}

function banner(kind, html) {
  const el = $("banner"); if (!el) return;
  el.innerHTML = `<div class="banner ${kind}" role="${kind === "err" ? "alert" : "status"}"><div class="msg">${html}</div>
    <button class="x" aria-label="Dismiss">×</button></div>`;
  el.querySelector(".x").onclick = clearBanner;
}
function clearBanner() { const el = $("banner"); if (el) el.innerHTML = ""; }
function toggleDemoBar() {
  const el = $("demo-bar");
  if (el.innerHTML) { el.innerHTML = ""; return; }
  el.innerHTML = `<div class="inline-bar">
    <span class="muted">Fill this session with generated data to try the UI at scale.</span>
    <label class="help" for="demo-n" style="margin:0">Endpoints</label>
    <input class="input is-small" type="number" min="1" max="20000" value="10000" id="demo-n">
    <button class="btn btn-sm btn-primary" id="demo-go">Load</button>
    <button class="btn btn-sm btn-ghost" id="demo-x">Cancel</button></div>`;
  $("demo-x").onclick = () => (el.innerHTML = "");
  $("demo-go").onclick = async () => {
    const n = Math.min(20000, Math.max(1, Number($("demo-n").value) || 0));
    busy($("demo-go"), true);
    try { await api(`/api/sessions/${cur.id}/demo`, json("POST", { n })); el.innerHTML = ""; sessionView(cur.id); }
    catch (e) { el.innerHTML = ""; banner("err", esc(e.message)); }
  };
}

function paintKpis() {
  const s = cur.session, c = cur.counts;
  const hs = c.hypothesesByStatus || {}, fs = c.findingsBySeverity || {};
  const running = s.status === "running";
  $("kpis").innerHTML = `
    <div class="kpi ${running ? "live" : ""}"><div class="kpi-label">Spend${running ? ` <span class="pill st-running sq" style="height:18px"><span class="dot"></span>live</span>` : ""}</div>
      <div class="kpi-value">${!s.cost_usd && !cur.engine?.price && (s.tokens_in || s.tokens_out) ? `<span class="muted" title="No price on the profile, so tokens can't be turned into dollars">—</span>` : fmtCost(s.cost_usd)}</div>
      <div class="kpi-foot">${num(s.tokens_in)} in · ${num(s.tokens_out)} out${!cur.engine?.price && s.status !== "configuring" ? ` · <a href="#/profiles" title="Set a price on the profile to see dollars">no price set</a>` : ""}</div></div>
    <div class="kpi"><div class="kpi-label">Steps</div><div class="kpi-value">${num(s.steps)}</div><div class="kpi-foot">tool calls by the agent</div></div>
    <div class="kpi"><div class="kpi-label">Findings</div><div class="kpi-value">${num(c.findings)}</div><div class="kpi-foot">${sevCounts(fs)}</div></div>
    <div class="kpi"><div class="kpi-label">Confirmed</div><div class="kpi-value">${num(hs.confirmed || 0)}<small> of ${num(c.hypotheses)}</small></div>
      <div class="kpi-foot">${num(hs.testing || 0)} testing · ${num(hs.proposed || 0)} proposed</div></div>
    <div class="kpi"><div class="kpi-label">Attack paths</div><div class="kpi-value">${num(c.chains)}</div><div class="kpi-foot">${plural(c.screenshots || 0, "screenshot")}</div></div>
    <div class="kpi"><div class="kpi-label">Endpoints</div><div class="kpi-value">${num(c.assets)}</div><div class="kpi-foot">discovered surface</div></div>`;
}
function paintTabs() {
  const nav = $("tabs"); if (!nav) return;
  nav.innerHTML = TABS.map(([k, label, n]) =>
    `<a href="#/s/${esc(encodeURIComponent(cur.id))}?tab=${k}" data-tab="${k}" class="${cur.tab === k ? "on" : ""}" ${cur.tab === k ? `aria-current="page"` : ""}>${label}${n ? `<span class="n">${num(n(cur.counts))}</span>` : ""}</a>`).join("");
  nav.querySelectorAll("a").forEach((a) => (a.onclick = (e) => { e.preventDefault(); goTab(a.dataset.tab); }));
}
// switch tab without a hashchange (which would rebuild the whole page and reconnect SSE)
function goTab(tab, opts = {}) {
  cur.tab = tab; cur.opts = opts;
  history.replaceState(null, "", `#/s/${encodeURIComponent(cur.id)}?tab=${tab}`);
  paintTabs(); renderTab();
}
function renderTab() {
  liveRefresh = () => {};
  const b = $("tab-body");
  const r = ({ overview: renderOverview, plan: renderPlan, findings: renderFindings, hypotheses: renderHypotheses, paths: renderPaths,
     endpoints: renderEndpoints, evidence: renderEvidence, activity: renderActivity })[cur.tab](b);
  if (r && r.catch) r.catch((e) => { b.innerHTML = `<div class="banner err"><div class="msg">${esc(e.message)}</div></div>`; });
}

// ---- overview: severity, top findings, hypothesis pipeline, paths, live feed, scope, config
const SEVS = ["critical", "high", "medium", "low", "info"];
const HSTATUS = ["proposed", "testing", "confirmed", "refuted", "abandoned"];
const SEV_COLOR = { critical: "#ff4d5e", high: "#ff8a3d", medium: "#f5c84c", low: "#4cb3ff", info: "#6b7688" };
const HYP_COLOR = { proposed: "#6b7688", testing: "#f5c84c", confirmed: "#3ecf8e", refuted: "#a082ff", abandoned: "#3a4352" };
function stackBar(keys, counts) {
  const total = keys.reduce((a, k) => a + (counts[k] || 0), 0);
  if (!total) return `<div class="bar"></div>`;
  return `<div class="bar" role="img" aria-label="${keys.map((k) => `${counts[k] || 0} ${k}`).join(", ")}">${keys.filter((k) => counts[k])
    .map((k) => `<i class="${k}" style="flex:${counts[k]}" title="${num(counts[k])} ${k}"></i>`).join("")}</div>`;
}
function legend(keys, counts, colors, attr) {
  return `<div class="legend">${keys.map((k) =>
    `<button data-${attr}="${k}"><span class="sw" style="background:${colors[k]}"></span>${k}<b>${num(counts[k] || 0)}</b></button>`).join("")}</div>`;
}
// The overview's left column: everything in it follows the counts, so it is redrawn
// whenever they change (a new finding, a confirmed hypothesis, a new path).
function ovLeft(c) {
  return `
      <section class="card"><div class="card-head"><h2 class="card-title">Findings by severity <span class="n">${num(c.findings)}</span></h2>
        <button class="btn btn-ghost btn-sm" data-go="findings">View all</button></div>
        <div class="card-body">${c.findings ? stackBar(SEVS, c.findingsBySeverity || {}) + legend(SEVS, c.findingsBySeverity || {}, SEV_COLOR, "sev")
          : `<p class="muted">No findings yet. A finding is recorded once the agent has proof: a request and a response that show the issue.</p>`}</div></section>
      <section class="card"><div class="card-head"><h2 class="card-title">Top findings</h2></div>
        <div class="card-body flush" id="ov-top"><p class="muted" style="padding:16px">Loading…</p></div></section>
      <section class="card"><div class="card-head"><h2 class="card-title">Hypotheses <span class="n">${num(c.hypotheses)}</span></h2>
        <button class="btn btn-ghost btn-sm" data-go="hypotheses">View all</button></div>
        <div class="card-body">${c.hypotheses ? stackBar(HSTATUS, c.hypothesesByStatus || {}) + legend(HSTATUS, c.hypothesesByStatus || {}, HYP_COLOR, "hs")
          : `<p class="muted">The agent hasn't raised any hypotheses yet.</p>`}</div></section>
      <section class="card"><div class="card-head"><h2 class="card-title">Attack paths <span class="n">${num(c.chains)}</span></h2>
        ${c.chains ? `<button class="btn btn-ghost btn-sm" data-go="paths">View all</button>` : ""}</div>
        <div class="card-body flush" id="ov-paths">${c.chains ? "" : `<p class="muted" style="padding:16px">None yet. A path appears when the agent links findings into one route to impact.</p>`}</div></section>
`;
}
const ovCountsSig = (c) => JSON.stringify([c.findings, c.findingsBySeverity, c.hypotheses, c.hypothesesByStatus, c.chains]);
function renderOverview(b) {
  const c = cur.counts, s = cur.session;
  let cfg = {}; try { cfg = JSON.parse(s.config_json || "{}"); } catch {}
  const eng = cur.engine || { profile: null, profileMissing: false, baseUrl: "", model: "", overridden: {}, servers: [], hasKey: false };
  const own = `<span class="muted"> · set on this session</span>`;
  b.innerHTML = `
  <div class="grid-2">
    <div class="stack" id="ov-left">${ovLeft(c)}</div>
    <div class="stack">
      <section class="card"><div class="card-head"><h2 class="card-title">Live activity</h2>
        ${s.status === "running" ? statusPill("running") : ""}</div>
        <div class="card-body flush"><ul class="feed" id="ov-feed"></ul></div>
        <div class="card-foot"><span class="muted">Newest first</span><button class="btn btn-ghost btn-sm" data-go="activity">Full activity</button></div></section>
      <section class="card"><div class="card-head"><h2 class="card-title">Scope</h2>
        <button class="btn btn-sm" id="scope-edit">Edit</button></div>
        <div class="card-body" id="ov-scope"></div></section>
      <section class="card"><div class="card-head"><h2 class="card-title">Run configuration</h2></div>
        <div class="card-body"><dl class="kv">
          <dt>Goal</dt><dd>${esc(s.goal_text)}</dd>
          <dt>Profile</dt><dd id="rc-profile"></dd>
          <dt>Model</dt><dd><span class="mono">${esc(eng.model || "—")}</span>${eng.overridden.model ? own : ""}</dd>
          <dt>Endpoint</dt><dd><span class="mono break">${esc(eng.baseUrl || "—")}</span>${eng.overridden.baseUrl ? own : ""}</dd>
          <dt>Price</dt><dd>${eng.price ? `<span class="mono">$${eng.price.input}</span> in · <span class="mono">$${eng.price.output}</span> out${eng.price.cacheRead != null ? ` · <span class="mono">$${eng.price.cacheRead}</span> cached` : ""} <span class="muted">per 1M tokens${eng.priceSource === "list" ? " · list price" : ""}</span>` : `<span class="muted">not set — spend shows tokens only</span>`}</dd>
          <dt>Key</dt><dd>${!eng.hasKey ? `<span style="color:var(--c-med)">none</span>` : eng.profile ? "from the profile" : `<span class="mono">OPERATOR_PROVIDER_KEY</span>`}</dd>
          <dt>Scope enforcement</dt><dd>by the agent's instructions — there is no network-level block yet</dd>
          <dt>MCP servers</dt><dd>${eng.servers.length ? `<span class="pills">${eng.servers.map((m) => `<span class="pill mono" title="${esc(m.type)}">${esc(m.name)}</span>`).join("")}</span>` : "recorder only"}</dd>
          <dt>Context</dt><dd>${cfg.context ? `${num(cfg.context.length)} characters <button class="btn btn-ghost btn-sm" id="ctx-toggle">Show</button>
            <pre class="code cfg-ctx hidden" id="ctx-body">${esc(cfg.context)}</pre>` : "none"}</dd>
          <dt>Tool-output cap</dt><dd id="rc-tool"></dd>
        </dl></div></section>
    </div>
  </div>`;
  const bindGo = (root) => {
    root.querySelectorAll("[data-go]").forEach((x) => (x.onclick = () => goTab(x.dataset.go)));
    root.querySelectorAll("[data-sev]").forEach((x) => (x.onclick = () => goTab("findings", { severity: x.dataset.sev })));
    root.querySelectorAll("[data-hs]").forEach((x) => (x.onclick = () => goTab("hypotheses", { status: x.dataset.hs })));
  };
  bindGo(b);
  const ctx = $("ctx-toggle");
  if (ctx) ctx.onclick = () => { const p = $("ctx-body"); p.classList.toggle("hidden"); ctx.textContent = p.classList.contains("hidden") ? "Show" : "Hide"; };
  paintScope();
  $("scope-edit").onclick = editScope;
  paintProfileRow();
  paintToolRow();

  const loadTop = async () => {
    const r = await api(`/api/sessions/${cur.id}/findings?limit=5&sort=severity&dir=desc`);
    const el = $("ov-top"); if (!el) return;
    el.innerHTML = r.rows.length ? `<table class="tbl"><tbody>${r.rows.map((f) => `
      <tr class="row" data-id="${esc(f.id)}" tabindex="0"><td style="width:1%">${sevPill(f.severity)}</td>
        <td class="cell-clip"><span title="${esc(f.detail)}">${esc(f.detail)}</span></td>
        <td class="right nowrap">${verifyPill(f.verify_json)}</td>
        <td class="right nowrap muted">${rel(f.created_at)}</td></tr>`).join("")}</tbody></table>`
      : `<p class="muted" style="padding:16px">Nothing proven yet.</p>`;
    el.querySelectorAll("tr.row").forEach((tr) => {
      tr.onclick = () => goTab("findings", { open: tr.dataset.id });
      tr.onkeydown = (e) => { if (e.key === "Enter") tr.onclick(); };
    });
  };
  const loadPaths = async () => {
    if (!cur.counts.chains) return;
    const { chains } = await api(`/api/sessions/${cur.id}/chains`);
    const el = $("ov-paths"); if (!el) return;
    el.innerHTML = `<ul class="feed">${chains.slice(0, 4).map((ch, i) => {
      const steps = JSON.parse(ch.steps_json || "[]");
      return `<li class="k-chain" data-i="${i}" tabindex="0" style="cursor:pointer"><span class="dot"></span>
        <span class="what"><b>${esc(ch.impact || "Attack path")}</b><span class="muted"> · ${plural(steps.length, "step")}</span></span><time>${rel(ch.created_at)}</time></li>`;
    }).join("")}</ul>`;
    el.querySelectorAll("li").forEach((li) => {
      li.onclick = () => goTab("paths", { open: +li.dataset.i });
      li.onkeydown = (e) => { if (e.key === "Enter") li.onclick(); };
    });
  };
  const loadFeed = async () => {
    const rows = await api(`/api/sessions/${cur.id}/events?tail=12`);
    const el = $("ov-feed"); if (!el) return;
    el.innerHTML = rows.length ? rows.reverse().map(feedItem).join("") : `<li><span></span><span class="what muted">No activity yet. Start the session to set the agent going.</span></li>`;
  };
  let sig = ovCountsSig(cur.counts);
  liveRefresh = debounce(() => {
    loadFeed().catch(() => {});
    const now = ovCountsSig(cur.counts);
    if (now === sig) return;
    sig = now;
    const left = $("ov-left"); if (!left) return;
    left.innerHTML = ovLeft(cur.counts);
    bindGo(left);
    loadTop().catch(() => {}); loadPaths().catch(() => {});
  }, 600);
  return Promise.all([loadTop(), loadPaths(), loadFeed()]);
}
// The Profile row of Run configuration: which profile the session runs on, and an inline
// switch to another one (needed when its profile was deleted). Not while it runs.
function paintProfileRow() {
  const el = $("rc-profile"); if (!el) return;
  const eng = cur.engine || {};
  const canChange = cur.session.status !== "running";
  el.innerHTML = (eng.profile
      ? `<a href="#/profiles">${esc(eng.profile.name)}</a><div class="muted">endpoint, model, key and MCP servers are read from it at each start</div>`
      : eng.profileMissing ? `<span style="color:var(--c-med)">deleted</span><div class="muted">pick another profile to run this session again</div>`
      : `<span class="muted">none</span>`)
    + (canChange ? `<button class="btn ${eng.profile ? "btn-ghost " : ""}btn-sm mt-2" id="rc-change">${eng.profile ? "Change" : "Pick a profile"}</button>` : "");
  const btn = $("rc-change"); if (!btn) return;
  btn.onclick = async () => {
    const rows = await api("/api/profiles").catch(() => []);
    if (!rows.length) { el.insertAdjacentHTML("beforeend", `<p class="note err">No profiles yet. <a href="#/profiles">Create one</a>.</p>`); btn.remove(); return; }
    el.innerHTML = `<div class="select is-small is-fullwidth"><select id="rc-sel" aria-label="Profile for this session">
        ${rows.map((p) => `<option value="${esc(p.id)}" ${p.id === eng.profile?.id ? "selected" : ""}>${esc(p.name)} · ${esc(p.model || "no model")}</option>`).join("")}
      </select></div>
      <p class="help">The session will use this profile's endpoint, model, key and MCP servers. Anything set on the session itself is dropped.</p>
      <div class="actions mt-2"><button class="btn btn-primary btn-sm" id="rc-save">Use this profile</button>
        <button class="btn btn-ghost btn-sm" id="rc-cancel">Cancel</button><span class="note err" id="rc-err"></span></div>`;
    $("rc-cancel").onclick = paintProfileRow;
    $("rc-save").onclick = async () => {
      const save = $("rc-save"); busy(save, true);
      try {
        await api(`/api/sessions/${encodeURIComponent(cur.id)}/profile`, json("PATCH", { profileId: $("rc-sel").value }));
        const d = await api(`/api/sessions/${encodeURIComponent(cur.id)}`);
        cur.session = d.session; cur.engine = d.engine;
        paintHeader(); renderTab();
      } catch (e) { $("rc-err").textContent = e.message; busy(save, false); }
    };
  };
}

// The Tool-output cap row of Run configuration: how much of each command result the model keeps in
// context. Shows the effective limit and whether it is this session's own or the global default,
// with an inline editor. Not while the run is live — the cap is read when a run starts.
function paintToolRow() {
  const el = $("rc-tool"); if (!el) return;
  const t = cur.toolOutput; if (!t) { el.textContent = "default"; return; }
  const kb = (b) => Math.round(b / 1024), eff = t.effective, isOverride = !!t.override;
  const canChange = cur.session.status !== "running";
  el.innerHTML = `<span class="mono">${num(eff.max_lines)}</span> lines · <span class="mono">${kb(eff.max_bytes)}</span> KB per command result`
    + `<div class="muted">${isOverride ? "set on this session" : `the default (${num(t.default.max_lines)} lines · ${kb(t.default.max_bytes)} KB)`} — opencode keeps the head and tail; full HTTP evidence is kept regardless</div>`
    + (canChange ? `<button class="btn btn-ghost btn-sm mt-2" id="rc-tool-edit">Change</button>` : "");
  const btn = $("rc-tool-edit"); if (!btn) return;
  btn.onclick = () => {
    el.innerHTML = `<div class="dual-in">
        <div class="unit-in"><input class="input" id="rc-tool-lines" type="number" min="20" max="${t.ceiling.lines}" value="${eff.max_lines}"><span>lines</span></div>
        <div class="unit-in"><input class="input" id="rc-tool-kb" type="number" min="2" max="${kb(t.ceiling.bytes)}" value="${kb(eff.max_bytes)}"><span>KB</span></div>
      </div>
      <p class="help">Smaller = leaner context, less detail per command. Range 20–${num(t.ceiling.lines)} lines, 2–${kb(t.ceiling.bytes)} KB.</p>
      <div class="actions mt-2"><button class="btn btn-primary btn-sm" id="rc-tool-save">Save</button>
        <button class="btn btn-ghost btn-sm" id="rc-tool-reset">Reset to default</button>
        <button class="btn btn-ghost btn-sm" id="rc-tool-cancel">Cancel</button><span class="note err" id="rc-tool-err"></span></div>`;
    $("rc-tool-cancel").onclick = paintToolRow;
    const send = async (body, b) => {
      busy(b, true);
      try {
        await api(`/api/sessions/${encodeURIComponent(cur.id)}/config`, json("PATCH", body));
        cur.toolOutput = (await api(`/api/sessions/${encodeURIComponent(cur.id)}`)).toolOutput;
        paintToolRow();
      } catch (e) { $("rc-tool-err").textContent = e.message; busy(b, false); }
    };
    $("rc-tool-save").onclick = () => {
      const l = Number(val("rc-tool-lines")), k = Number(val("rc-tool-kb"));
      send({ toolMaxLines: l > 0 ? l : undefined, toolMaxBytes: k > 0 ? Math.round(k * 1024) : undefined }, $("rc-tool-save"));
    };
    $("rc-tool-reset").onclick = () => send({ reset: true }, $("rc-tool-reset"));
  };
}

const SCOPE_KIND = { host: "exact host", domain: "exact host", wildcard: "any subdomain, not the bare domain", url: "URL host", cidr: "IP range" };
function paintScope() {
  const el = $("ov-scope"); if (!el) return;
  const scope = JSON.parse(cur.session.scope_json || "[]");
  el.innerHTML = scope.length
    ? `<div class="pills">${scope.map((e) => `<span class="pill mono break" title="${esc(SCOPE_KIND[e.kind] || e.kind)}" style="height:auto;min-height:22px;white-space:normal">${esc(e.value)}</span>`).join("")}</div>
       <p class="help mt-3">A plain domain is that one host; <span class="mono">*.domain</span> is its subdomains. Anything not listed is off-limits to the agent.</p>`
    : `<p class="muted">Nothing in scope. The agent won't touch any target until you add one.</p>`;
}
function editScope() {
  const el = $("ov-scope"); const btn = $("scope-edit");
  const scope = JSON.parse(cur.session.scope_json || "[]");
  btn.classList.add("hidden");
  el.innerHTML = `<label class="label" for="scope-ta">One entry per line</label>
    <textarea class="textarea mono" id="scope-ta" rows="6">${esc(scope.map((e) => e.value).join("\n"))}</textarea>
    <p class="help"><span class="mono">example.com</span> is that one host; <span class="mono">*.example.com</span> is its subdomains, not the bare domain.${cur.session.status === "running" ? " The running agent is told to re-read scope before each new host, so it sees the change at its next one." : ""}</p>
    <div class="actions mt-3"><button class="btn btn-primary btn-sm" id="scope-save">Save scope</button>
      <button class="btn btn-ghost btn-sm" id="scope-cancel">Cancel</button><span class="note err" id="scope-err"></span></div>`;
  $("scope-ta").focus();
  $("scope-cancel").onclick = () => { btn.classList.remove("hidden"); paintScope(); };
  $("scope-save").onclick = async () => {
    const save = $("scope-save"); busy(save, true);
    try {
      await api(`/api/sessions/${cur.id}/scope`, json("PATCH", { scope: $("scope-ta").value.split("\n").map((x) => x.trim()).filter(Boolean) }));
      cur.session = (await api(`/api/sessions/${encodeURIComponent(cur.id)}`)).session;
      btn.classList.remove("hidden"); paintScope(); paintHeader();
    } catch (e) { $("scope-err").textContent = e.message; busy(save, false); }
  };
}

// readable one-liners for the activity feed
function describe(e) {
  let p = {}; try { p = JSON.parse(e.payload_json || "{}"); } catch {}
  const t = e.type;
  const short = (x, n = 140) => { const s = typeof x === "string" ? x : JSON.stringify(x); return s.length > n ? s.slice(0, n) + "…" : s; };
  if (t === "hypothesis.create") return ["hyp", `New hypothesis <b>${esc(short(p.title || "", 120))}</b>`];
  if (t === "hypothesis.update") return ["hyp", `Hypothesis ${p.status ? `marked <b>${esc(p.status)}</b>` : "updated"}`];
  if (t === "finding.record") return ["finding", `Finding recorded${p.severity ? ` · <b>${esc(p.severity)}</b>` : ""}${p.exchanges ? ` <span class="muted">· ${plural(p.exchanges, "exchange")} as evidence</span>` : ""}`];
  if (t === "finding.retest") return [p.reproduced ? "finding" : "warn", p.reproduced ? `Retest: <b>reproduced</b> <span class="muted">· replayed the proving request, still ${esc(String(p.new))}</span>` : `Retest: <b>NOT reproduced</b> <span class="muted">· was ${esc(String(p.old ?? "?"))}, now ${esc(String(p.new ?? "no status"))} — recheck</span>`];
  if (t === "finding.verify") return [p.status === "verified" ? "finding" : p.status === "refuted" ? "warn" : "muted",
    p.status === "verified" ? `Verified <b>✓</b> <span class="muted">· oracle held on a fresh request (${esc(String(p.replayed ?? "?"))})</span>`
    : p.status === "refuted" ? `<b>NOT verified</b> <span class="muted">· oracle failed on replay — recheck</span>`
    : `Verify: <b>unverified</b> <span class="muted">· ${esc(String(p.oracle || "no oracle"))}</span>`];
  if (t === "skill.loaded") return ["tool", `Loaded skill <b>${esc(p.id || "")}</b>${p.title ? ` <span class="muted">· ${esc(p.title)}</span>` : ""}`];
  if (t === "skill.miss") return ["warn", `Asked for a skill that doesn't exist: <b>${esc(p.query || "")}</b> <span class="muted">· logged to the backlog</span>`];
  if (t === "http.exchange") return ["tool", `<b>${esc(p.method || "HTTP")}</b> <span class="mono">${esc(short(p.url || "", 160))}</span> → <b>${esc(p.status ?? "no answer")}</b>${p.ms != null ? ` <span class="muted">${num(p.ms)} ms · kept as evidence</span>` : ""}`];
  if (t === "chain.record") return ["chain", "Attack path recorded"];
  if (t === "screenshot.attach") return ["ok", "Screenshot attached"];
  if (t === "asset.record") return ["", `${plural(p.count || 0, "asset")} recorded`];
  if (t === "tools.detected") return ["", `Toolbox ready · ${num((p.present || []).length)} CLI tools on PATH${p.missing && p.missing.length ? ` <span class="muted">· missing: ${esc(p.missing.join(", "))}</span>` : ""}`];
  if (t === "target.add") return ["sub", `Target registered <b>${esc(short(p.name || "", 120))}</b>${p.kind && p.kind !== "app" ? ` <span class="muted">· ${esc(p.kind)}</span>` : ""}`];
  if (t === "coverage.record") return [p.outcome === "blocked" ? "warn" : "ok", `Checklist · <b>${esc(p.class || "")}</b> ${p.outcome === "found" ? "finding" : p.outcome === "na" ? "n/a" : p.outcome === "blocked" ? "needs creds" : "clean"}${p.target && p.target !== "recon" ? "" : " <span class=\"muted\">· recon</span>"}`];
  if (t === "browser.map") return ["tool", `Browser explored <span class="mono">${esc(short(p.url || "", 120))}</span> · <b>${num(p.pages || 0)}</b> page(s), <b>${num(p.api || 0)}</b> API call(s), ${num(p.shots || 0)} shot(s)${p.auth && (p.auth.loginForm || p.auth.saw401) ? ` <span class="muted">· login/wall seen</span>` : ""}`];
  if (t === "app.map") return ["sub", `Mapped app · <b>${num(p.features || 0)}</b> feature(s), <b>${num(p.objects || 0)}</b> object type(s)${p.roles ? `, ${num(p.roles)} role(s)` : ""}${p.auth_state ? ` <span class="muted">· ${esc(p.auth_state)}</span>` : ""}`];
  if (t === "intent.add") return ["sub", `Frontier · added intent <b>${esc(short(p.title || "", 140))}</b>`];
  if (t === "intent.close") return ["ok", `Frontier · intent ${p.result === "refuted" ? "refuted" : "done"}`];
  if (t === "spec.ingest") return ["tool", `Ingested ${esc(p.kind || "")} spec · <b>${num(p.endpoints || 0)}</b> endpoint(s), ${num(p.objects || 0)} IDOR object(s) → frontier`];
  if (t === "probe.paths") return ["tool", `Probed <b>${num(p.sent || 0)}</b> known paths on <span class="mono">${esc(short(p.base || "", 120))}</span> · <b>${num(p.hits || 0)}</b> exist`];
  if (t === "recon.takeover") return [p.hits ? "finding" : "tool", `Takeover check · <b>${num(p.checked || 0)}</b> host(s)${p.hits ? ` · <b>${num(p.hits)}</b> likely takeover${p.services && p.services.length ? ` <span class="muted">(${esc(p.services.filter(Boolean).join(", "))})</span>` : ""}` : " · none"}`];
  if (t === "recon.sweep") return [p.hits ? "finding" : "tool", `Swept <b>${num(p.checked || 0)}</b> host(s) · <b>${num(p.live || 0)}</b> live${p.path ? ` · <span class="mono">${esc(short(p.path, 60))}</span>` : ""}${p.hits ? ` · <b>${num(p.hits)}</b> matched` : ""}`];
  if (t === "recon.battery") return [p.hits ? "finding" : "tool", `Battery <b>${esc(p.class || "")}</b> across <b>${num(p.checked || 0)}</b> host(s) · <b>${num(p.live || 0)}</b> live${p.hits ? ` · <b>${num(p.hits)}</b> matched` : ""}${p.anomalies ? ` · <b>${num(p.anomalies)}</b> differ` : ""}`];
  if (t === "target.hosts") return ["tool", `Attached <b>${num(p.added || 0)}</b> host(s) to a target · <b>${num(p.total || 0)}</b> total`];
  if (t === "creds.needed") return ["warn", `<b>Needs credentials</b> · ${esc(short(p.name || p.target || "", 80))}${p.reason ? ` <span class="muted">— ${esc(short(p.reason, 160))}</span>` : ""}`];
  if (t === "note") return ["", `Note: ${esc(short(p.text || "", 200))}`];
  if (t === "scope.edit") return ["", "Scope edited"];
  if (t === "demo.seed") return ["", `Demo data loaded (${num(p.n)} endpoints)`];
  if (t === "stopped") return ["", `Stopped${p.reason ? ` — ${esc(p.reason)}` : ""}`];
  if (t === "session.idle" || t === "session.done") return ["ok", "Agent finished"];
  if (t === "session.tool.failed") return ["err", `Tool <b>${esc(e.tool || p.tool || "call")}</b> failed${p.error ? `: ${esc(short(p.error, 160))}` : ""}`];
  if (t.endsWith(".error")) return ["err", `Error: ${esc(short(p.error || p, 220))}`];
  if (t === "session.tool.success") {
    const out = String(p.output || "").trim();
    return ["", `↳ <b>${esc(e.tool || p.tool || "tool")}</b> ${out ? `<span class="mono">${esc(short(out, 400))}</span>` : `<span class="muted">returned nothing</span>`}`];
  }
  if (t === "session.tool.called" || t.startsWith("session.tool")) {
    const tool = e.tool || p.tool || "tool", args = p.input ? toolArgs(p.input) : "";
    const head = p.intent ? `<span class="intent">${esc(short(p.intent.replace(/\s+/g, " "), 300))}</span>` : `<b>${esc(toolLabel(tool, p.input))}</b>`;
    return ["tool", `${head}<span class="cmd"><span class="t">${esc(tool)}</span>${args ? ` <span class="mono">${esc(args)}</span>` : ""}</span>`];
  }
  if (t === "agent.said") return ["say", `<span class="say">${esc(short(p.text || "", 600))}</span>`];
  if (t === "guard.repeat") return ["warn", `<b>Same call ${num(p.times)} times</b> — told the agent to use what it has and change approach <span class="cmd"><span class="mono">${esc(short(p.call || "", 200))}</span></span>`];
  if (t === "guard.drift") return ["warn", `<b>${num(p.calls)} tool calls with nothing recorded</b> — told the agent to take stock and pick the next lead`];
  if (t === "guard.recon") return ["warn", `<b>${num(p.newAssets)} endpoints catalogued, nothing confirmed</b> — told the agent to stop enumerating and exploit a concrete app`];
  if (t === "guard.unfinished") return ["warn", `<b>Said DONE with ${num(p.proposed)} ${p.proposed === 1 ? "lead" : "leads"} still untested</b> — sent it back to test or abandon each before finishing`];
  if (t === "guard.coverage" && p.kind === "scope") return ["warn", `<b>Said DONE but ${num(p.gap || 0)} in-scope ${p.gap === 1 ? "domain has" : "domains have"} no target</b> — sent it back to cover the rest of the scope`];
  if (t === "guard.coverage" && p.kind === "credentials") return ["warn", `<b>Said DONE with apps only tested unauthenticated</b> — sent it back to exhaust the pre-auth surface and record what credentials it needs`];
  if (t === "guard.coverage" && p.kind === "auth") return ["warn", `<b>Said DONE with apps whose auth posture is undecided</b> — sent it back to decide each (unauthenticated / credentialed / auth_wall) before finishing`];
  if (t === "guard.coverage" && p.kind === "depth") return ["warn", `<b>Said DONE with apps marked covered but barely tested</b> — sent it back to open each in a browser and exercise its real features, not just the front door`];
  if (t === "guard.coverage" && p.kind === "recon_ingest") return ["warn", `<b>Recon found far more hosts than it recorded</b> — sent it back to put every live/resolved host into the asset graph before moving on`];
  if (t === "guard.coverage" && p.kind === "sweep") return ["warn", `<b>Said DONE having touched only a fraction of the live hosts</b> — sent it back to sweep every live host in each cluster, not test one and assert the rest`];
  if (t === "guard.coverage" && p.kind === "host_depth") return ["warn", `<b>Said DONE with a cluster tested per-cluster, not per-host</b> — sent it back to battery every mechanical class across every host, so a range-host gets the same depth as a solo one`];
  if (t === "guard.coverage" && p.kind === "recon_complete") return ["warn", `<b>Said DONE but recon isn't demonstrably complete</b> — sent it back to scan every declared IP range and assign every live host to an application`];
  if (t === "guard.coverage") return ["warn", `<b>Said DONE with the ${esc(p.phase || "")} checklist not covered</b> — pointed it at the next ${p.kind === "correlation" ? "correlation pass" : "target"}${p.targets ? ` <span class="muted">· ${num(p.targets)} ${p.targets === 1 ? "target" : "targets"}</span>` : ""}`];
  if (t === "guard.verify") return ["warn", `<b>Said DONE with ${num(p.unverified || 0)} finding(s) unverified</b> — sent it back to verify each against the oracle`];
  if (t === "guard.coverage.stalled") return ["warn", `<b>Checklist still open but no progress</b> — let the run finish; the gaps stay visible on the Plan board`];
  if (t === "guard.frontier") return ["warn", `<b>Said DONE with ${num(p.open || 0)} concrete ${p.open === 1 ? "lead" : "leads"} still open</b> — sent it back to work the per-endpoint frontier before finishing`];
  if (t === "guard.permission") return ["warn", `<b>Wanted approval</b> for ${esc(p.action || "an action")}${p.resources?.length ? ` on <span class="mono">${esc(short(p.resources.join(", "), 160))}</span>` : ""} — refused automatically; nobody is there to approve during a run`];
  if (t === "guard.question") return ["warn", `<b>Asked a question</b>${p.title ? ` “${esc(short(p.title, 200))}”` : ""} — nobody answers during a run; told to decide and carry on`];
  if (t === "guard.quiet") return p.jobs?.length
    ? ["wait", `Still waiting for ${plural(p.jobs.length, "background job")} after ${num(p.minutes)} min <span class="cmd"><span class="mono">${esc(short(p.jobs[0], 200))}</span></span>`]
    : ["warn", `<b>No word from the agent for ${num(p.minutes)} min</b> — it may be waiting on the model provider`];
  if (t === "run.waiting") return ["wait", `<b>Waiting for ${plural(p.count || p.jobs?.length || 1, "background job")}</b> — the agent ended its turn and picks up again by itself when ${(p.count || 1) === 1 ? "it finishes" : "they finish"}${p.jobs?.length ? ` <span class="cmd"><span class="mono">${esc(short(p.jobs[0], 200))}</span></span>` : ""}`];
  if (t === "run.resumed") return ["wait", p.nudged ? "Background work finished — told the agent to carry on" : "Background work finished — the agent picked up again"];
  if (t === "run.continue") return ["warn", `<b>The agent stopped to report</b> — nobody answers during a run, so it was told to carry on, or to reply DONE if the scope is covered`];
  if (t === "subagent.spawned") return ["sub", `<b>Subagent started</b>${p.title ? ` · ${esc(short(p.title, 120))}` : ""}`];
  if (t === "guard.subagent") return p.allowed
    ? ["sub", `Subagent approved <span class="muted">· ${num(p.running)} of ${num(p.cap)} running</span>`]
    : ["warn", `<b>Subagent limit reached (${num(p.cap)})</b> — told the agent to wait for one to finish before starting another`];
  if (t === "guard.error") return ["err", `Couldn't reach the agent: ${esc(short(p.error || "", 200))}`];
  if (t === "model.retry") return ["warn", `Model call failed, retrying${p.attempt ? ` (attempt ${num(p.attempt)})` : ""}${p.error ? `: ${esc(short(p.error, 160))}` : ""}`];
  return ["", `<span class="mono">${esc(t)}</span> <span class="mono">${esc(short(p, 100))}</span>`];
}
// The part of a tool call's arguments a person wants to read: the command, URL, path or
// query, else the arguments as compact key=value pairs.
// A plain name for what a command does, for tool calls the agent didn't explain.
const CMD_LABEL = [
  [/^(nmap|masscan|naabu|rustscan)$/, "Port scan"], [/^nuclei$/, "Template scan"], [/^(subfinder|amass|assetfinder|findomain)$/, "Subdomain discovery"],
  [/^(dnsx|dig|host|nslookup|massdns|puredns)$/, "DNS lookup"], [/^httpx$/, "HTTP probe"], [/^(katana|gospider|hakrawler|gau|waybackurls)$/, "Crawl for URLs"],
  [/^sqlmap$/, "SQL injection test"], [/^(ffuf|gobuster|feroxbuster|dirsearch|wfuzz)$/, "Content discovery"], [/^(curl|wget|http|xh)$/, "HTTP request"],
  [/^(trufflehog|gitleaks)$/, "Secret scan"], [/^(chromium|chromium-browser|google-chrome)$/, "Browser"], [/^(python3?|node|bun|deno|ruby|perl|go)$/, "Run a script"],
  [/^(cat|head|tail|less|grep|rg|jq|ls|find|wc|sort|uniq|awk|sed|cut)$/, "Look through output"], [/^(whatweb|wafw00f|wappalyzer)$/, "Fingerprint"],
  [/^(openssl|sslscan|testssl\.sh|tlsx)$/, "TLS check"], [/^(nc|ncat|netcat|socat|telnet)$/, "Raw connection"], [/^whois$/, "WHOIS lookup"],
  [/^(echo|printf|tee|mkdir|cp|mv|touch|cd)$/, "Prepare files"],
];
function toolLabel(tool, input) {
  const t = String(tool || "").toLowerCase();
  if (t === "read") return "Read a file";
  if (t === "write" || t === "edit") return "Write a file";
  if (t === "grep" || t === "glob") return "Search files";
  if (t === "webfetch") return "Fetch a page";
  if (t === "wait") return "Wait for a background job";
  if (t === "subagent") return "Spawn a subagent";
  if (t === "execute") return /\btools\.operator\./.test(String(input?.code || "")) ? "Record work" : "Run a script";
  const cmd = typeof input?.command === "string" ? input.command : typeof input?.cmd === "string" ? input.cmd : "";
  if (!cmd) return tool || "Tool call";
  // first real program: skip env assignments and wrappers like sudo/timeout/env
  const words = cmd.trim().split(/[\s|;&]+/).filter(Boolean);
  let i = 0;
  while (i < words.length && (/^[A-Z_][A-Z0-9_]*=/.test(words[i]) || /^(sudo|timeout|env|nice|nohup|time|stdbuf|xargs)$/.test(words[i]) || /^-|^\d+[smh]?$/.test(words[i]))) i++;
  const prog = (words[i] || "").split("/").pop();
  for (const [re, label] of CMD_LABEL) if (re.test(prog)) return label;
  return prog ? `Run ${prog}` : "Shell command";
}

function toolArgs(input) {
  if (typeof input !== "object" || !input) return String(input ?? "");
  const pick = input.command ?? input.cmd ?? input.url ?? input.filePath ?? input.path ?? input.pattern ?? input.query ?? input.description
    ?? (typeof input.code === "string" ? input.code.replace(/\s+/g, " ").trim() : undefined);
  const s = typeof pick === "string" ? pick
    : Object.entries(input).map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`).join(" ");
  return s.length > 400 ? s.slice(0, 400) + "…" : s;
}
function feedItem(e) {
  const [k, html] = describe(e);
  const long = html.replace(/<[^>]+>/g, "").length > 90;
  return `<li class="k-${k}${long ? " long" : ""}"${long ? ` title="Click to expand"` : ""}><span class="dot"></span><span class="what">${html}</span><time title="${esc(stamp(e.ts))}">${clock(e.ts)}</time></li>`;
}

// ---- generic server-backed table: search, facet filter, sortable headers, pager,
// optional detail row that expands in place under the clicked row.
function dataTable(b, { path, cols, facets, facetParam, defaultSort, detail, hydrate, limit = 50, preset = {}, placeholder = "Search" }) {
  const st = { q: "", filter: preset.filter || "", offset: 0, limit, sort: defaultSort.key, dir: defaultSort.dir, open: new Set(preset.open ? [preset.open] : []) };
  b.innerHTML = `
    <div class="toolbar">
      <label class="search">${I.search}<input class="input" id="t-q" placeholder="${esc(placeholder)}" aria-label="${esc(placeholder)}"></label>
      <div class="seg" id="t-seg" role="group" aria-label="Filter"></div>
    </div>
    <section class="card"><div class="tbl-wrap"><table class="tbl">
      <thead id="t-head"></thead><tbody id="t-rows"></tbody></table></div>
      <div class="pager"><span id="t-info"></span><div class="btns">
        <button class="btn btn-sm" id="t-prev">Previous</button><button class="btn btn-sm" id="t-next">Next</button></div></div>
    </section>`;
  const paintSeg = () => {
    const f = facets();
    const total = f.reduce((a, x) => a + x.count, 0);
    $("t-seg").innerHTML = [{ v: "", label: "All", count: total }, ...f].map((x) =>
      `<button class="${st.filter === x.v ? "on" : ""}" data-v="${esc(x.v)}">${x.color ? `<span class="sw" style="background:${x.color}"></span>` : ""}${esc(x.label)}<span class="n">${num(x.count)}</span></button>`).join("");
    $("t-seg").querySelectorAll("button").forEach((btn) => (btn.onclick = () => { st.filter = btn.dataset.v; st.offset = 0; paintSeg(); load(); }));
  };
  const paintHead = () => {
    $("t-head").innerHTML = `<tr>${cols.map((c, i) => {
      const xs = (c.right ? " right" : "") + (c.hideSm ? " hide-sm" : "");
      if (!c.sort) return `<th class="${xs}">${c.h}</th>`;
      const on = st.sort === c.sort;
      return `<th class="sortable ${on ? "sorted" : ""}${xs}" data-i="${i}" aria-sort="${on ? (st.dir === "asc" ? "ascending" : "descending") : "none"}">${c.h}<span class="arr">${on ? (st.dir === "asc" ? "↑" : "↓") : "↕"}</span></th>`;
    }).join("")}</tr>`;
    $("t-head").querySelectorAll(".sortable").forEach((th) => (th.onclick = () => {
      const c = cols[+th.dataset.i];
      if (st.sort === c.sort) st.dir = st.dir === "asc" ? "desc" : "asc"; else { st.sort = c.sort; st.dir = c.dir || "desc"; }
      st.offset = 0; paintHead(); load();
    }));
  };
  const load = async () => {
    const qs = new URLSearchParams({ limit: st.limit, offset: st.offset, sort: st.sort, dir: st.dir });
    if (st.q) qs.set("q", st.q);
    if (st.filter) qs.set(facetParam, st.filter);
    const r = await api(`/api/sessions/${cur.id}/${path}?${qs}`);
    const body = $("t-rows"); if (!body) return;
    body.innerHTML = r.rows.map((row) => {
      const open = detail && st.open.has(row.id);
      return `<tr class="${detail ? "row" : ""} ${open ? "open" : ""}" data-id="${esc(row.id)}" ${detail ? `tabindex="0" aria-expanded="${open}"` : ""}>${cols.map((c) => `<td class="${c.cls || ""}${c.hideSm ? " hide-sm" : ""}">${c.c(row)}</td>`).join("")}</tr>`
        + (open ? `<tr class="detail"><td colspan="${cols.length}">${detail(row)}</td></tr>` : "");
    }).join("") || `<tr><td colspan="${cols.length}" class="has-text-centered muted" style="padding:32px">${st.q || st.filter ? "Nothing matches this filter." : "Nothing recorded yet."}</td></tr>`;
    if (hydrate) {
      const byId = new Map(r.rows.map((row) => [row.id, row]));
      body.querySelectorAll("tr.detail").forEach((tr) => { const row = byId.get(tr.previousElementSibling?.dataset.id); if (row) hydrate(row, tr.firstElementChild); });
    }
    if (detail) body.querySelectorAll("tr.row").forEach((tr) => {
      tr.onclick = () => { st.open.has(tr.dataset.id) ? st.open.delete(tr.dataset.id) : st.open.add(tr.dataset.id); load(); };
      tr.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); tr.onclick(); } };
    });
    const from = r.total ? r.offset + 1 : 0, to = Math.min(r.offset + r.limit, r.total);
    $("t-info").textContent = `${num(from)}–${num(to)} of ${num(r.total)}`;
    $("t-prev").disabled = r.offset <= 0;
    $("t-next").disabled = to >= r.total;
  };
  $("t-q").oninput = debounce((e) => { st.q = e.target.value.trim(); st.offset = 0; load(); });
  $("t-prev").onclick = () => { st.offset = Math.max(0, st.offset - st.limit); load(); };
  $("t-next").onclick = () => { st.offset += st.limit; load(); };
  paintSeg(); paintHead();
  return { done: load(), refresh: () => { paintSeg(); load().catch(() => {}); } };
}

function renderFindings(b) {
  const t = dataTable(b, {
    path: "findings", facetParam: "severity", placeholder: "Search findings",
    preset: { filter: cur.opts.severity, open: cur.opts.open },
    defaultSort: { key: "severity", dir: "desc" },
    facets: () => SEVS.map((s) => ({ v: s, label: s, count: cur.counts.findingsBySeverity?.[s] || 0, color: SEV_COLOR[s] })),
    cols: [
      { h: "Severity", sort: "severity", dir: "desc", cls: "nowrap", c: (r) => sevPill(r.severity) },
      { h: "Finding", sort: "detail", dir: "asc", cls: "cell-clip", c: (r) => `<span style="color:var(--text)">${esc(r.detail)}</span>` },
      { h: "Hypothesis", hideSm: true, cls: "nowrap muted", c: (r) => r.hypothesis_title ? `<span class="clip" style="display:inline-block;max-width:260px;vertical-align:bottom">${esc(r.hypothesis_title)}</span>` : "—" },
      { h: "Found", sort: "created", dir: "desc", right: true, hideSm: true, cls: "right nowrap muted", c: (r) => `<span title="${esc(stamp(r.created_at))}">${rel(r.created_at)}</span>` },
    ],
    detail: findingDetail,
    hydrate: (r, td) => fillExchanges(td, r),
  });
  let seen = cur.counts.findings;
  liveRefresh = debounce(() => { if (cur.counts.findings !== seen) { seen = cur.counts.findings; t.refresh(); } }, 800);
  return t.done;
}

// A finding, laid out for someone who has to verify or fix it: what, impact, how to
// reproduce, then the evidence. Exchanges operator captured itself come first and are
// marked as such; anything the agent pasted is labelled as the agent's own report.
function findingDetail(r) {
  const ex = JSON.parse(r.exchange_ids_json || "[]");
  const agentHttp = r.request || r.response;
  const agentCmd = r.command || r.output;
  return `
    <p class="sec-h">Finding</p><p class="prose">${esc(r.detail)}</p>
    ${r.impact ? `<p class="sec-h">Impact</p><p class="prose">${esc(r.impact)}</p>` : ""}
    ${r.reproduce ? `<p class="sec-h">Steps to reproduce</p><p class="prose">${esc(r.reproduce)}</p>` : ""}
    <dl class="kv mt-3">
      <dt>Severity</dt><dd>${sevPill(r.severity)}</dd>
      ${r.retest ? `<dt>Retest</dt><dd>${retestPill(r.retest)}</dd>` : ""}
      <dt>Hypothesis</dt><dd>${r.hypothesis_title ? esc(r.hypothesis_title) : "—"}</dd>
      <dt>Recorded</dt><dd>${esc(stamp(r.created_at))}</dd>
      <dt>ID</dt><dd class="mono">${esc(r.id)}</dd>
    </dl>
    <p class="sec-h">Evidence</p>
    ${ex.length ? `<div class="ex-slot" data-ids="${esc(ex.join(","))}"><p class="muted">Loading ${plural(ex.length, "exchange")}…</p></div>` : ""}
    ${agentCmd ? `<div class="ex">
      <div class="ex-head"><span class="pill sq">command</span><span class="muted">reported by the agent</span><span class="grow"></span>
        <button class="btn btn-sm" data-copy="cmd">Copy command</button></div>
      <div class="code-pair one"><div><p class="help mb-1">Command</p><pre class="code" data-k="cmd">${esc(r.command || "—")}</pre></div>
        <div><p class="help mb-1">Output</p><pre class="code">${esc(r.output || "—")}</pre></div></div></div>` : ""}
    ${agentHttp ? `<div class="ex">
      <div class="ex-head"><span class="pill sq">HTTP</span><span class="muted">pasted by the agent, not captured by operator</span></div>
      <div class="code-pair"><div><p class="help mb-1">Request</p><pre class="code">${esc(r.request || "—")}</pre></div>
        <div><p class="help mb-1">Response</p><pre class="code">${esc(r.response || "—")}</pre></div></div></div>` : ""}
    ${!ex.length && !agentHttp && !agentCmd ? `<p class="muted">No evidence was recorded with this finding.</p>` : ""}`;
}

const exCache = new Map(); // exchange id → exchange; they never change once recorded
async function fillExchanges(td, r) {
  const slot = td.querySelector(".ex-slot");
  bindCopy(td);
  if (!slot) return;
  const ids = slot.dataset.ids.split(",").filter(Boolean);
  const missing = ids.filter((id) => !exCache.has(id));
  try {
    if (missing.length) for (const x of await api(`/api/sessions/${encodeURIComponent(cur.id)}/exchanges?ids=${encodeURIComponent(missing.join(","))}`)) exCache.set(x.id, x);
  } catch (e) { slot.innerHTML = `<p class="note err">Couldn't load the evidence: ${esc(e.message)}</p>`; return; }
  if (!slot.isConnected) return;
  slot.innerHTML = ids.map((id, i) => {
    const x = exCache.get(id);
    if (!x) return `<p class="note err">Exchange <span class="mono">${esc(id)}</span> is missing.</p>`;
    const cls = x.status >= 500 ? "s5" : x.status >= 400 ? "s4" : x.status >= 300 ? "s3" : x.status >= 200 ? "s2" : "";
    return `<div class="ex">
      <div class="ex-head">
        ${ids.length > 1 ? `<span class="ex-n">${i + 1}</span>` : ""}
        <span class="pill sq mono">${esc(x.method)}</span><span class="url mono" title="${esc(x.url)}">${esc(x.url)}</span>
        <span class="ex-status ${cls}">${esc(x.status ?? "no status")}</span>
        <span class="muted nowrap">${num(x.duration_ms)} ms · ${fmtSize(x.bytes)} · ${esc(stamp(x.created_at))}</span>
        <span class="pill ok-pill" title="operator sent this request itself and stored exactly what went out and what came back">captured by operator</span>
      </div>
      <div class="code-pair">
        <div><div class="help mb-1 ex-cap">Request <button class="btn btn-sm btn-ghost" data-copy="req">Copy</button></div><pre class="code" data-k="req">${esc(x.request)}</pre></div>
        <div><div class="help mb-1 ex-cap">Response <button class="btn btn-sm btn-ghost" data-copy="res">Copy</button></div><pre class="code" data-k="res">${esc(x.response)}</pre></div>
      </div>
      ${x.notes?.length ? `<p class="help mt-1">${esc(x.notes.join(" · "))}</p>` : ""}
      <div class="help mb-1 mt-2 ex-cap">Send it again <button class="btn btn-sm btn-ghost" data-copy="rep">Copy</button></div>
      <pre class="code ex-rep" data-k="rep">${esc(x.reproduce)}</pre>
    </div>`;
  }).join("");
  bindCopy(slot);
}
const fmtSize = (n) => (n < 1024 ? `${num(n)} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KiB` : `${(n / 1048576).toFixed(1)} MiB`);

// Copy buttons copy the text of the matching pre in the same block.
function bindCopy(root) {
  root.querySelectorAll("[data-copy]").forEach((btn) => {
    btn.onclick = async (ev) => {
      ev.stopPropagation();
      const pre = btn.closest(".ex")?.querySelector(`pre[data-k="${btn.dataset.copy}"]`);
      if (!pre) return;
      const text = pre.textContent;
      let done = false;
      try { await navigator.clipboard.writeText(text); done = true; } catch {
        const ta = document.createElement("textarea"); ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
        document.body.appendChild(ta); ta.select(); try { done = document.execCommand("copy"); } catch {} ta.remove();
      }
      const was = btn.textContent; btn.textContent = done ? "Copied" : "Select and copy"; setTimeout(() => (btn.textContent = was), 1400);
    };
  });
}
// A compact per-asset triage line from its recon meta (set by the sweep / takeover check):
// HTTP status, a live/takeover badge, the page title and a tech fingerprint — so the breadth
// operator probed is legible at a glance, not just a column of bare hostnames.
function assetTriage(r) {
  let m = r.meta || r.meta_json || {};
  if (typeof m === "string") { try { m = JSON.parse(m || "{}"); } catch { m = {}; } }
  if (!m || typeof m !== "object") return "";
  const bits = [];
  if (m.takeover) bits.push(`<span class="pill sq warn">takeover${m.service ? ` · ${esc(String(m.service))}` : ""}</span>`);
  else if (m.live === false) bits.push(`<span class="pill sq">dead</span>`);
  else if (m.hit) bits.push(`<span class="pill sq ok">hit</span>`);
  if (m.status) bits.push(`<b>${num(m.status)}</b>`);
  if (m.title) bits.push(esc(short(String(m.title), 60)));
  if (m.tech) bits.push(`<span class="muted">${esc(short(String(m.tech), 50))}</span>`);
  return bits.join(" · ") || (m.via ? `<span class="muted">${esc(String(m.via))}</span>` : "");
}
function renderEndpoints(b) {
  const kinds = () => Object.keys(cur.counts.assetsByKind || {}).sort();
  const t = dataTable(b, {
    path: "assets", facetParam: "kind", placeholder: "Search endpoints, hosts, URLs",
    defaultSort: { key: "value", dir: "asc" },
    facets: () => kinds().map((k) => ({ v: k, label: k, count: cur.counts.assetsByKind[k] })),
    cols: [
      { h: "Kind", sort: "kind", dir: "asc", cls: "nowrap", c: (r) => `<span class="pill sq">${esc(r.kind)}</span>` },
      { h: "Value", sort: "value", dir: "asc", cls: "cell-clip", c: (r) => `<span class="url" title="${esc(r.value)}">${esc(r.value)}</span>` },
      { h: "Triage", hideSm: true, cls: "cell-clip muted", c: (r) => assetTriage(r) },
      { h: "Seen", sort: "created", dir: "desc", right: true, hideSm: true, cls: "right nowrap muted", c: (r) => rel(r.created_at) },
    ],
  });
  let seen = cur.counts.assets;
  liveRefresh = debounce(() => { if (cur.counts.assets !== seen) { seen = cur.counts.assets; t.refresh(); } }, 800);
  return t.done;
}

// ---- hypotheses: one list. Filter by status, search, sort, page. A row shows status,
// title, a one-line peek and confidence; click to expand rationale, evidence and
// screenshots inline. Everything shown is already in the row, so expanding costs no request.
const expanded = new Set();
const EV_PEEK = 6; // evidence lines shown before "Show all"
const HYP_SORTS = [["confidence", "Confidence"], ["status", "Status"], ["title", "Title"], ["updated", "Last updated"], ["created", "Created"]];
async function shotsFor() {
  if (!cur.shots) cur.shots = await api(`/api/sessions/${cur.id}/screenshots`).catch(() => []);
  return cur.shots;
}
function renderHypotheses(b) {
  const st = { q: "", status: cur.opts.status || "", offset: 0, limit: 25, sort: "confidence", dir: "desc" };
  b.innerHTML = `
    <div class="toolbar">
      <label class="search">${I.search}<input class="input" id="h-q" placeholder="Search hypotheses" aria-label="Search hypotheses"></label>
      <div class="seg" id="h-seg" role="group" aria-label="Filter by status"></div>
      <div class="sortgrp">
        <label class="help" for="h-sort" style="margin:0">Sort by</label>
        <div class="select is-small"><select id="h-sort">${HYP_SORTS.map(([k, l]) => `<option value="${k}">${l}</option>`).join("")}</select></div>
        <button class="btn btn-sm" id="h-dir"></button>
      </div>
    </div>
    <section class="card"><div class="list" id="h-list"></div>
      <div class="pager"><span id="h-info"></span><div class="btns">
        <button class="btn btn-sm" id="h-prev">Previous</button><button class="btn btn-sm" id="h-next">Next</button></div></div></section>`;
  const paintSeg = () => {
    const c = cur.counts.hypothesesByStatus || {};
    $("h-seg").innerHTML = [["", "All", cur.counts.hypotheses], ...HSTATUS.map((s) => [s, s, c[s] || 0])].map(([v, label, n]) =>
      `<button class="${st.status === v ? "on" : ""}" data-v="${v}">${v ? `<span class="sw" style="background:${HYP_COLOR[v]}"></span>` : ""}${label}<span class="n">${num(n)}</span></button>`).join("");
    $("h-seg").querySelectorAll("button").forEach((x) => (x.onclick = () => { st.status = x.dataset.v; st.offset = 0; paintSeg(); load(); }));
  };
  const paintDir = () => {
    const d = $("h-dir"); d.textContent = st.dir === "asc" ? "↑" : "↓";
    d.title = d.ariaLabel = st.dir === "asc" ? "Ascending — click for descending" : "Descending — click for ascending";
  };
  const load = async () => {
    const qs = new URLSearchParams({ limit: st.limit, offset: st.offset, sort: st.sort, dir: st.dir });
    if (st.q) qs.set("q", st.q);
    if (st.status) qs.set("status", st.status);
    const [r, shots] = await Promise.all([api(`/api/sessions/${cur.id}/hypotheses?${qs}`), shotsFor()]);
    const list = $("h-list"); if (!list) return;
    list.innerHTML = r.rows.map((h) => hypItem(h, shots)).join("")
      || `<p class="muted has-text-centered" style="padding:32px">${st.q || st.status ? "No hypothesis matches this filter." : "No hypotheses yet."}</p>`;
    list.querySelectorAll("[data-more]").forEach((btn) => (btn.onclick = () => {
      btn.parentElement.querySelectorAll(".ev-more").forEach((li) => li.classList.remove("hidden")); btn.remove();
    }));
    list.querySelectorAll(".item-head").forEach((head) => {
      head.onclick = () => {
        const item = head.parentElement, id = item.dataset.id;
        item.classList.toggle("open");
        head.setAttribute("aria-expanded", item.classList.contains("open"));
        item.classList.contains("open") ? expanded.add(id) : expanded.delete(id);
      };
      head.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); head.onclick(); } };
    });
    const from = r.total ? r.offset + 1 : 0, to = Math.min(r.offset + r.limit, r.total);
    $("h-info").textContent = `${num(from)}–${num(to)} of ${num(r.total)}`;
    $("h-prev").disabled = r.offset <= 0;
    $("h-next").disabled = to >= r.total;
  };
  $("h-q").oninput = debounce((e) => { st.q = e.target.value.trim(); st.offset = 0; load(); });
  $("h-prev").onclick = () => { st.offset = Math.max(0, st.offset - st.limit); load(); };
  $("h-next").onclick = () => { st.offset += st.limit; load(); };
  $("h-sort").onchange = (e) => { st.sort = e.target.value; st.dir = st.sort === "title" ? "asc" : "desc"; st.offset = 0; paintDir(); load(); };
  $("h-dir").onclick = () => { st.dir = st.dir === "asc" ? "desc" : "asc"; st.offset = 0; paintDir(); load(); };
  liveRefresh = debounce(() => { paintSeg(); load().catch(() => {}); }, 500);
  paintDir(); paintSeg();
  return load();
}
function hypItem(h, shots) {
  const ev = JSON.parse(h.evidence_json || "[]");
  const mine = shots.filter((s) => s.hypothesis_id === h.id);
  const conf = h.confidence == null ? null : Math.max(0, Math.min(100, h.confidence));
  const lvl = conf == null ? "" : conf >= 70 ? "hi" : conf >= 40 ? "mid" : "lo";
  const open = expanded.has(h.id);
  return `<div class="item ${open ? "open" : ""}" data-id="${esc(h.id)}">
    <div class="item-head" tabindex="0" role="button" aria-expanded="${open}">
      <span class="chev" aria-hidden="true">▶</span>
      ${statusPill(h.status)}
      <div style="min-width:0"><div class="item-title">${esc(h.title)}</div>
        <div class="item-peek">${esc(h.rationale) || "No rationale yet"}</div></div>
      ${conf == null ? `<span class="muted">—</span>` : `<div class="conf ${lvl}" title="Confidence ${conf}%">
        <div class="conf-track"><div class="conf-fill" style="width:${conf}%"></div></div><span class="conf-num">${conf}%</span></div>`}
    </div>
    <div class="item-body">
      <p class="sec-h">Hypothesis</p><p class="prose" style="color:var(--text)">${esc(h.title)}</p>
      <p class="sec-h">Rationale</p><p class="prose">${esc(h.rationale) || "<span class='muted'>None given.</span>"}</p>
      <p class="sec-h">Evidence <span class="muted">(${num(ev.length)})</span></p>
      ${ev.length ? `<ul class="ev-list">${ev.map((e, i) => `<li${i >= EV_PEEK ? ` class="hidden ev-more"` : ""}>${esc(e)}</li>`).join("")}</ul>
        ${ev.length > EV_PEEK ? `<button class="btn btn-ghost btn-sm more-btn" data-more>Show all ${num(ev.length)}</button>` : ""}` : `<p class="muted">None recorded yet.</p>`}
      ${mine.length ? `<p class="sec-h">Screenshots</p><div class="thumbs">${mine.map((s) =>
        `<a href="/api/sessions/${esc(encodeURIComponent(cur.id))}/screenshots/${esc(encodeURIComponent(s.id))}" target="_blank" rel="noopener"><img loading="lazy" src="/api/sessions/${esc(encodeURIComponent(cur.id))}/screenshots/${esc(encodeURIComponent(s.id))}" alt="${esc(s.caption || "screenshot")}"></a>`).join("")}</div>` : ""}
      <p class="help mt-3">Raised ${esc(stamp(h.created_at))} · updated ${rel(h.updated_at)} · <span class="mono">${esc(h.id)}</span></p>
    </div>
  </div>`;
}

// ---- attack paths: each recorded chain as a numbered stepper ending in its impact,
// with the hypotheses it builds on named, not just referenced by id.
// ---- plan: the coverage board. Phase strip + recon checklist + per-target per-class coverage.
// Pull-based mirror of the agent's operator_plan_get; the server derives the phase so this stays
// a dumb view. Short display labels live here; the canonical keys/order are plan.ts.
const PLAN_RECON = [["subdomains", "Subdomains"], ["resolve_probe", "Resolve & probe"], ["ports", "Ports & services"],
  ["wayback", "Wayback URLs"], ["js_secrets", "JS / secrets"], ["cluster", "Cluster into apps"]];
const PLAN_APP = [["route_discovery", "Routes"], ["authn_authz", "Auth & SSO"], ["access_control", "Access control"],
  ["injection", "Injection"], ["ssrf", "SSRF"], ["business_logic", "Business logic"], ["misconfig", "Misconfig"], ["known_cve", "Known CVEs"]];
const PLAN_PHASES = [["recon", "Recon"], ["testing", "Testing"], ["correlation", "Correlation"]];
const COV_WORD = { clean: "clean", found: "finding", na: "n/a", blocked: "needs creds" };
function covClass(outcome) { return outcome === "found" ? "cov-found" : outcome === "na" ? "cov-na" : outcome === "blocked" ? "cov-blocked" : outcome === "clean" ? "cov-clean" : "cov-pending"; }
// The mechanical classes operator_battery runs across every host in a cluster (plan.ts BATTERY_CLASSES).
const PLAN_BATTERY = ["route_discovery", "injection", "misconfig", "known_cve"];
// Per-host depth, shown on a cluster card: has every live host been run through the mechanical
// checklist, or is depth still stuck on one representative? Bottleneck = the least-covered class.
function batteryMeta(t) {
  const live = t.liveHosts || (t.hosts ? t.hosts.length : 0);
  if (live < 3) return "";
  const hc = t.hostClass || {};
  const na = new Set((t.cells || []).filter((c) => c.outcome === "na").map((c) => c.class));
  const req = PLAN_BATTERY.filter((k) => !na.has(k));
  if (!req.length) return "";
  const done = Math.min.apply(null, req.map((k) => Math.min(hc[k] || 0, live)));
  const full = done >= live;
  const anom = t.anomalies || 0;
  const bat = ` · <span class="${full ? "cov-clean" : "cov-pending"}" title="per-host depth: every live host run through the mechanical battery (${req.join(", ")})">battery ${full ? "✓ all hosts" : num(done) + "/" + num(live)}</span>`;
  const an = anom ? ` · <span class="needs-creds-tag" title="hosts that answered differently from the cluster — deep-dive individually">${num(anom)} differ</span>` : "";
  return bat + an;
}
const AUTH_BADGE = { credentialed: ["auth-in", "logged in"], auth_wall: ["auth-wall", "auth-walled"], unauthenticated: ["auth-none", "no auth"], unknown: ["auth-unk", "auth?"] };
function classChips(template, cells) {
  const by = Object.fromEntries((cells || []).map((c) => [c.class, c]));
  return `<div class="cov-chips">${template.map(([k, label]) => {
    const cell = by[k];
    const title = cell ? `${label}: ${COV_WORD[cell.outcome] || cell.outcome}${cell.evidence ? ` — ${cell.evidence}` : ""}${cell.note ? ` (${cell.note})` : ""}` : `${label}: not covered yet`;
    return `<span class="cov ${covClass(cell?.outcome)}" title="${esc(title)}">${esc(label)}</span>`;
  }).join("")}</div>`;
}
async function renderPlan(b) {
  liveRefresh = debounce(() => { if (cur.tab === "plan") renderPlan(b).catch(() => {}); }, 800);
  if (!b.children.length) b.innerHTML = `<p class="muted">Loading…</p>`;
  const v = await api(`/api/sessions/${cur.id}/plan`);
  const fr = await api(`/api/sessions/${cur.id}/intents`).catch(() => null);
  if (!v.targets.length && !v.recon.covered.length) {
    b.innerHTML = emptyState(I.target,
      v.recon && cur.session.status === "running" ? "The agent hasn't started the checklist yet" : "No plan yet",
      "operator keeps a coverage board. In recon the agent records discovery checks and registers each in-scope app as a target; then it works every risk class on each target before the run can finish. It fills in as the agent calls its planner tools.");
    return;
  }
  const open = v.targets.filter((t) => t.pending.length);
  const done = v.targets.filter((t) => !t.pending.length);
  const phaseStrip = `<div class="phase-strip">${PLAN_PHASES.map(([k, label], i) =>
    `<span class="phase ${v.phase === k ? "on" : ""}">${i + 1}. ${label}</span>`).join('<span class="phase-sep">→</span>')}</div>`;
  const dom = v.scope?.domains || [], gap = v.scope?.gap || [];
  const breadth = dom.length > 1 ? `<div class="scope-breadth ${gap.length ? "warn" : "ok"}">
      <span class="sb-count">${dom.length - gap.length}/${dom.length}</span> in-scope domains have a target${gap.length
        ? ` · <span class="muted">untouched: ${gap.slice(0, 12).map((d) => `<span class="mono">${esc(d)}</span>`).join(", ")}${gap.length > 12 ? `, +${gap.length - 12} more` : ""}</span>`
        : " · all reached"}</div>` : "";
  const authBadge = (st) => { const a = AUTH_BADGE[st || "unknown"] || AUTH_BADGE.unknown; return `<span class="auth-badge ${a[0]}">${esc(a[1])}</span>`; };
  const mapRow = (t) => {
    const parts = [];
    if (t.features && t.features.length) parts.push(`<div class="map-row"><span class="map-k">features</span> ${t.features.slice(0, 8).map((f) => `<span class="map-chip">${esc(f.name)}</span>`).join("")}${t.features.length > 8 ? `<span class="muted"> +${t.features.length - 8}</span>` : ""}</div>`);
    if (t.objects && t.objects.length) parts.push(`<div class="map-row"><span class="map-k">objects</span> ${t.objects.slice(0, 8).map((o) => `<span class="map-chip mono" title="test for IDOR/BOLA">${esc(o.type)}${o.id ? `=${esc(o.id)}` : ""}</span>`).join("")}</div>`);
    if (t.roles && t.roles.length) parts.push(`<div class="map-row"><span class="map-k">roles</span> ${t.roles.slice(0, 10).map((r) => `<span class="map-chip">${esc(r)}</span>`).join("")}</div>`);
    return parts.join("");
  };
  const targetCard = (t) => `
    <div class="tgt">
      <div class="tgt-head"><span class="tgt-name">${esc(t.name)} ${authBadge(t.authState)}</span>
        <span class="tgt-meta">${t.pending.length ? `${t.covered.length}/${PLAN_APP.length} covered` : "fully covered"}${t.blocked && t.blocked.length ? ` · <span class="needs-creds-tag">${t.blocked.length} need creds</span>` : ""}${t.tech ? ` · ${esc(t.tech)}` : ""}${t.hosts && t.hosts.length ? ` · ${plural(t.hosts.length, "host")}` : ""}${batteryMeta(t)}</span></div>
      ${classChips(PLAN_APP, t.cells)}
      ${mapRow(t)}
      ${t.skills && t.skills.length ? `<div class="tgt-skills">skills: ${t.skills.map((s) => `<span class="skill-chip">${esc(s)}</span>`).join(" ")}</div>` : ""}
      ${t.note ? `<div class="tgt-note">${esc(t.note)}</div>` : ""}</div>`;
  const fcounts = (fr && fr.counts) || { open: 0, active: 0, done: 0, total: 0 };
  const openIntents = (fr && fr.frontier) || [];
  const frontierPanel = openIntents.length ? `
    <section class="card"><div class="card-head"><h2 class="card-title">Frontier</h2>
      <span class="n">${num(fcounts.open + fcounts.active)} open · ${num(fcounts.done)} done</span></div>
      <div class="card-body">
        <p class="help">The exploration graph: concrete, ranked intents the agent works down — derived from the apps and objects it mapped (pulled with <span class="mono">operator_next</span>). Testing a class and recording it clears that class's intents.</p>
        <ul class="frontier-list">${openIntents.map((i) => `<li><span class="fr-tgt">${esc(i.targetName || "scope")}</span> <span class="fr-title">${esc(i.title)}</span>${i.rationale ? `<span class="fr-why">${esc(i.rationale)}</span>` : ""}</li>`).join("")}</ul>
      </div></section>`
    : (fcounts.done ? `
    <section class="card"><div class="card-head"><h2 class="card-title">Frontier</h2><span class="n">${num(fcounts.done)} done</span></div>
      <div class="card-body"><p class="help">Frontier clear — every derived intent has been worked. Mapping more of the apps (<span class="mono">operator_browser_map</span> / <span class="mono">operator_app_map</span>) surfaces new ones.</p></div></section>` : "");
  const credsGap = v.credsGap || [];
  const credsPanel = credsGap.length ? `
    <section class="card creds-card"><div class="card-head"><h2 class="card-title">Credentials needed</h2>
      <span class="n">${credsGap.length}</span></div>
      <div class="card-body">
        <p class="help">These apps are behind a login the agent couldn't get past, so their real attack surface — access control, IDOR/BOLA, business logic — was <b>not tested</b>. Provision a test account (two, for BOLA) and add it to the session's context, then re-run to go deeper.</p>
        <div class="creds-list">${credsGap.map((name) => `<span class="creds-app">${esc(name)}</span>`).join("")}</div>
      </div></section>` : "";
  b.innerHTML = `
    <section class="card"><div class="card-body">
      ${phaseStrip}
      ${breadth}
      <p class="help mt-2">The checklist is a floor, not a script — the minimum the agent must examine and prove it examined. The run won't finish while a target has uncovered classes or an in-scope domain has no target; a class that doesn't apply is marked <b>n/a</b> with a reason. A login the agent can't get past is marked <b>needs creds</b>, not clean.</p>
    </div></section>
    ${frontierPanel}
    ${credsPanel}
    <section class="card"><div class="card-head"><h2 class="card-title">Recon checklist</h2>
      <span class="n">${v.recon.covered.length}/${PLAN_RECON.length}</span></div>
      <div class="card-body">${classChips(PLAN_RECON, v.recon.cells)}</div></section>
    <section class="card"><div class="card-head"><h2 class="card-title">Targets</h2>
      <span class="n">${open.length} open · ${done.length} covered</span></div>
      <div class="card-body flush">
        ${v.targets.length ? `
          ${open.length ? `<div class="tgt-group"><p class="sec-h">Open</p>${open.map(targetCard).join("")}</div>` : ""}
          ${done.length ? `<div class="tgt-group"><p class="sec-h">Covered</p>${done.map(targetCard).join("")}</div>` : ""}`
          : `<p class="muted" style="padding:16px">No targets registered yet. In recon the agent groups the live in-scope apps into targets, one per app or cluster.</p>`}
      </div></section>
    <section class="card"><div class="card-head"><h2 class="card-title">Skills</h2>
      <span class="n" id="skill-n"></span></div>
      <div class="card-body"><p class="help">Prescriptive attack playbooks the agent loads for a matching stack — so a cheaper model follows a procedure instead of improvising. It's told to work a target's skill before marking its classes clean, through to real impact.</p>
        <div id="skill-lib" class="skill-lib"></div></div></section>`;
  renderSkillLib();
}

async function renderSkillLib() {
  const host = document.getElementById("skill-lib");
  if (!host) return;
  try {
    const all = (await api(`/api/skills`)).skills || [];
    const skills = all.filter((s) => s.enabled);
    const n = document.getElementById("skill-n"); if (n) n.textContent = `${skills.length} available`;
    host.innerHTML = skills.map((s) => `
      <details class="skill">
        <summary><span class="skill-chip">${esc(s.id)}</span> <b>${esc(s.title)}</b><span class="muted"> — ${esc(s.summary)}</span></summary>
        <div class="skill-body"><div class="skill-trig">triggers on: ${s.match.map((m) => `<span class="mono">${esc(m)}</span>`).join(", ")}</div><pre class="code">${esc(s.body)}</pre></div>
      </details>`).join("");
  } catch { host.innerHTML = `<p class="muted">Couldn't load skills.</p>`; }
}

async function renderPaths(b) {
  const seen = cur.counts.chains;
  liveRefresh = debounce(() => {
    if (cur.tab !== "paths" || cur.counts.chains === seen) return;
    // Paths are listed oldest first, so a new one lands at the end and indexes stay put.
    const open = [...b.querySelectorAll(".path")].map((p) => p.classList.contains("open"));
    renderPaths(b).then(() => b.querySelectorAll(".path").forEach((p, i) => {
      const on = open[i] ?? false;
      p.classList.toggle("open", on); p.querySelector(".path-head")?.setAttribute("aria-expanded", on);
    })).catch(() => {});
  }, 800);
  if (!b.children.length) b.innerHTML = `<p class="muted">Loading…</p>`;
  const { chains, hypotheses } = await api(`/api/sessions/${cur.id}/chains`);
  if (!chains.length) {
    b.innerHTML = emptyState(I.route, "No attack paths yet", "When the agent strings findings together into one route to impact, the path shows here step by step.");
    return;
  }
  const openIdx = cur.opts.open ?? 0;
  b.innerHTML = chains.map((c, i) => {
    const steps = JSON.parse(c.steps_json || "[]");
    const links = JSON.parse(c.hypothesis_ids_json || "[]");
    return `<section class="path ${i === openIdx ? "open" : ""}">
      <div class="path-head" tabindex="0" role="button" aria-expanded="${i === openIdx}">
        <span class="path-idx">PATH ${i + 1}</span>
        <div style="min-width:0"><div class="path-impact">${esc(c.impact || "Attack path")}</div>
          <div class="path-meta">${plural(steps.length, "step")} · ${plural(links.length, "linked hypothesis", "linked hypotheses")} · recorded ${rel(c.created_at)}</div></div>
        <span class="chev" aria-hidden="true">▶</span>
      </div>
      <div class="path-body">
        <ol class="steps">${steps.map((s) => `<li>${esc(s)}</li>`).join("")}<li class="impact">${esc(c.impact || "Impact")}</li></ol>
        ${links.length ? `<p class="sec-h">Built on</p><div class="links">${links.map((id) => {
          const h = hypotheses[id];
          return h ? `<span class="hlink">${statusPill(h.status)}<span class="t">${esc(h.title)}</span></span>` : `<span class="hlink mono">${esc(id)}</span>`;
        }).join("")}</div>` : ""}
      </div></section>`;
  }).join("");
  b.querySelectorAll(".path-head").forEach((h) => {
    h.onclick = () => { const p = h.parentElement; p.classList.toggle("open"); h.setAttribute("aria-expanded", p.classList.contains("open")); };
    h.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); h.onclick(); } };
  });
}

// ---- evidence: screenshots the agent attached. Click one to view it full width.
async function renderEvidence(b) {
  const seen = cur.counts.screenshots;
  liveRefresh = debounce(() => {
    if (cur.tab === "evidence" && cur.counts.screenshots !== seen) renderEvidence(b).catch(() => {});
  }, 800);
  cur.shots = null;
  const shots = await shotsFor();
  if (!shots.length) {
    b.innerHTML = emptyState(I.image, "No screenshots yet", "The agent attaches browser screenshots as proof while it works. They collect here and on the hypothesis they support.");
    return;
  }
  b.innerHTML = `<div class="shots">${shots.map((s) => `
    <figure class="shot">
      <button aria-label="Enlarge screenshot"><img loading="lazy" src="/api/sessions/${esc(encodeURIComponent(cur.id))}/screenshots/${esc(encodeURIComponent(s.id))}" alt="${esc(s.caption || "screenshot")}"></button>
      <figcaption class="cap break">${esc(s.caption || s.file || "Screenshot")}<span class="muted">${esc(stamp(s.created_at))}</span></figcaption>
    </figure>`).join("")}</div>`;
  b.querySelectorAll(".shot button").forEach((btn) => (btn.onclick = () => {
    const f = btn.parentElement; f.classList.toggle("big");
    btn.setAttribute("aria-label", f.classList.contains("big") ? "Shrink screenshot" : "Enlarge screenshot");
    if (f.classList.contains("big")) f.scrollIntoView({ block: "nearest" });
  }));
}

// ---- activity: the readable event stream, newest first, live.
async function renderActivity(b) {
  b.innerHTML = `
    <div class="toolbar">
      <span class="muted">The full transcript (tool input and output, reasoning, usage) is kept in the session log.</span>
      <span class="grow"></span>
      <a class="btn btn-primary btn-sm" href="/api/sessions/${esc(encodeURIComponent(cur.id))}/export.zip" title="Analytics + logs + report + SARIF, compressed">${I.download} Export (.zip)</a>
      <details class="dl-more"><summary>Raw files</summary>
        <div class="dl-raw">
          <a class="btn btn-sm" href="/api/sessions/${esc(encodeURIComponent(cur.id))}/report.md">${I.download} Report (.md)</a>
          <a class="btn btn-sm" href="/api/sessions/${esc(encodeURIComponent(cur.id))}/findings.sarif">${I.download} SARIF</a>
          <a class="btn btn-sm" href="/api/sessions/${esc(encodeURIComponent(cur.id))}/log.jsonl">${I.download} Log (.jsonl)</a>
          <a class="btn btn-sm" href="/api/sessions/${esc(encodeURIComponent(cur.id))}/export.json">${I.download} Analytics (.json)</a>
        </div>
      </details>
    </div>
    <section class="card"><ul class="feed" id="act"></ul></section>`;
  let cursor = 0;
  const first = await api(`/api/sessions/${cur.id}/events?tail=200`);
  const ul = $("act"); if (!ul) return;
  ul.innerHTML = first.length ? first.slice().reverse().map(feedItem).join("") : `<li><span></span><span class="what muted">No activity yet.</span></li>`;
  cursor = first.reduce((m, e) => Math.max(m, e.id), 0);
  liveRefresh = debounce(async () => {
    const rows = await api(`/api/sessions/${cur.id}/events?after=${cursor}`).catch(() => []);
    const el = $("act"); if (!el || !rows.length) return;
    if (!cursor) el.innerHTML = "";
    for (const e of rows) { cursor = Math.max(cursor, e.id); el.insertAdjacentHTML("afterbegin", feedItem(e)); }
    while (el.children.length > 400) el.lastElementChild.remove();
  }, 400);
}

// ---------------- account (any signed-in user: change your own password) ----------------
async function accountView() {
  markNav("account"); page("page narrow");
  view.innerHTML = `
  <header class="page-head"><div class="lead">
    <h1 class="page-title">Account</h1>
    <p class="page-sub">Signed in as <b>${esc(me)}</b>${myRole === "admin" ? ' <span class="pill admin">admin</span>' : ""}.</p>
  </div></header>
  <section class="card" id="pw-card"><div class="card-head"><h2 class="card-title">Change your password</h2></div>
    <form class="card-body" id="pw-form" novalidate>
      <div class="field"><label class="label" for="pw-cur">Current password</label>
        <input class="input mono" id="pw-cur" type="password" autocomplete="current-password"></div>
      <div class="field"><label class="label" for="pw-new">New password</label>
        <input class="input mono" id="pw-new" type="password" autocomplete="new-password" placeholder="at least 4 characters"></div>
      <div class="field"><label class="label" for="pw-new2">Confirm new password</label>
        <input class="input mono" id="pw-new2" type="password" autocomplete="new-password"></div>
      <div class="form-actions">
        <p class="note" id="pw-note" role="status"></p>
        <button class="btn btn-primary" id="pw-go" type="submit">Update password</button>
      </div>
    </form>
  </section>`;
  const note = (cls, msg) => { const n = $("pw-note"); n.className = "note " + cls; n.textContent = msg; };
  $("pw-form").onsubmit = async (e) => {
    e.preventDefault();
    const cur = $("pw-cur").value, nw = $("pw-new").value, nw2 = $("pw-new2").value;
    if (nw.length < 4) return note("err", "The new password must be at least 4 characters.");
    if (nw !== nw2) return note("err", "The two new-password fields don't match.");
    const btn = $("pw-go"); busy(btn, true); note("busy", "Updating…");
    try {
      await api("/api/account/password", json("POST", { current: cur, next: nw }));
      note("ok", "Password updated.");
      $("pw-cur").value = $("pw-new").value = $("pw-new2").value = "";
    } catch (ex) { note("err", ex.message); }
    busy(btn, false);
  };
}

// ---------------- users (admin only: create / edit / delete accounts) ----------------
async function usersView() {
  markNav("users"); page();
  if (myRole !== "admin") {
    view.innerHTML = `<header class="page-head"><div class="lead"><h1 class="page-title">Users</h1></div></header>
      <div class="banner err"><div class="msg"><b>Admins only.</b> Your account can change its own password under <a href="#/account">Account</a>.</div></div>`;
    return;
  }
  view.innerHTML = `
  <header class="page-head"><div class="lead">
    <h1 class="page-title">Users</h1>
    <p class="page-sub">Accounts that can sign in. Admins manage users; a plain user runs sessions and can change only its own password.</p>
  </div></header>
  <div class="grid-2">
    <section class="card"><div class="card-head"><h2 class="card-title">Accounts <span class="n" id="u-n"></span></h2></div>
      <div class="list" id="u-list"></div></section>
    <section class="card"><div class="card-head"><h2 class="card-title">New user</h2></div>
      <form class="card-body" id="u-form" novalidate>
        <div class="field"><label class="label" for="u-name">Username</label>
          <input class="input mono" id="u-name" placeholder="alice" autocapitalize="off" spellcheck="false" autocomplete="off"></div>
        <div class="field"><label class="label" for="u-pass">Password</label>
          <input class="input mono" id="u-pass" type="password" placeholder="at least 4 characters" autocomplete="new-password"></div>
        <div class="field"><label class="label" for="u-role">Role</label>
          <div class="select is-fullwidth"><select id="u-role">
            <option value="user">user — runs sessions, manages its own account</option>
            <option value="admin">admin — also manages users</option>
          </select></div></div>
        <div class="form-actions">
          <p class="note" id="u-note" role="status"></p>
          <button class="btn btn-primary" id="u-go" type="submit">Create user</button>
        </div>
      </form>
    </section>
  </div>`;
  const formNote = (cls, msg) => { const n = $("u-note"); n.className = "note " + cls; n.textContent = msg; };
  const load = async () => {
    const rows = await api("/api/users");
    $("u-n").textContent = rows.length ? num(rows.length) : "";
    const list = $("u-list");
    list.innerHTML = rows.map((u) => {
      const self = u.username === me;
      return `<div class="item" data-id="${esc(u.id)}"><div class="card-body">
        <div class="is-flex is-justify-content-space-between" style="gap:12px;align-items:flex-start;flex-wrap:wrap">
          <div style="min-width:0;flex:1 1 200px">
            <div class="item-title">${esc(u.username)}${self ? ' <span class="muted">(you)</span>' : ""} <span class="pill ${u.role === "admin" ? "admin" : ""}">${esc(u.role)}</span></div>
            <div class="item-peek">created ${rel(u.created_at)}</div>
          </div>
          <div class="actions" style="flex:none">
            ${self ? `<a class="btn btn-sm" href="#/account">Change my password</a>`
                   : `<button class="btn btn-sm make">${u.role === "admin" ? "Make user" : "Make admin"}</button>
                      <button class="btn btn-sm reset">Reset password</button>
                      <button class="btn btn-sm btn-ghost del">Delete</button>`}
          </div>
        </div>
        <div class="reset-row hidden mt-2">
          <input class="input mono" type="password" placeholder="new password (min 4)" autocomplete="new-password">
          <button class="btn btn-sm reset-go">Set</button>
          <button class="btn btn-sm btn-ghost reset-cancel">Cancel</button>
        </div>
        <p class="note mt-2 row-note" role="status"></p>
      </div></div>`;
    }).join("") || `<div class="empty"><div class="ico">${I.users}</div><h3>No users</h3></div>`;
    list.querySelectorAll(".item").forEach((item) => {
      const u = rows.find((r) => r.id === item.dataset.id);
      const rn = item.querySelector(".row-note");
      const rowNote = (cls, msg) => { rn.className = "note mt-2 row-note " + cls; rn.textContent = msg; };
      const mk = item.querySelector(".make");
      if (mk) mk.onclick = async () => {
        busy(mk, true);
        try { await api(`/api/users/${u.id}`, json("POST", { role: u.role === "admin" ? "user" : "admin" })); await load(); }
        catch (ex) { rowNote("err", ex.message); busy(mk, false); }
      };
      const resetRow = item.querySelector(".reset-row");
      const resetBtn = item.querySelector(".reset");
      if (resetBtn) resetBtn.onclick = () => { resetRow.classList.toggle("hidden"); if (!resetRow.classList.contains("hidden")) resetRow.querySelector("input").focus(); };
      const rc = item.querySelector(".reset-cancel");
      if (rc) rc.onclick = () => { resetRow.classList.add("hidden"); resetRow.querySelector("input").value = ""; };
      const rg = item.querySelector(".reset-go");
      if (rg) rg.onclick = async () => {
        const pw = resetRow.querySelector("input").value;
        if (pw.length < 4) return rowNote("err", "At least 4 characters.");
        busy(rg, true);
        try {
          await api(`/api/users/${u.id}`, json("POST", { password: pw }));
          rowNote("ok", "Password reset."); resetRow.classList.add("hidden"); resetRow.querySelector("input").value = "";
        } catch (ex) { rowNote("err", ex.message); }
        busy(rg, false);
      };
      const del = item.querySelector(".del");
      if (del) del.onclick = (e) => {
        const box = e.currentTarget.parentElement;
        box.innerHTML = `<span class="help">Delete ${esc(u.username)}?</span>
          <button class="btn btn-sm btn-danger confirm">Delete user</button>
          <button class="btn btn-sm keep">Keep</button>`;
        box.querySelector(".keep").onclick = () => load();
        box.querySelector(".confirm").onclick = async () => {
          try { await api(`/api/users/${u.id}`, { method: "DELETE" }); await load(); }
          catch (ex) { rowNote("err", ex.message); }
        };
      };
    });
  };
  await load();
  $("u-form").onsubmit = async (e) => {
    e.preventDefault();
    const username = val("u-name"), password = $("u-pass").value, role = $("u-role").value;
    if (!username) return formNote("err", "Enter a username.");
    if (password.length < 4) return formNote("err", "The password must be at least 4 characters.");
    const btn = $("u-go"); busy(btn, true); formNote("busy", "Creating…");
    try {
      await api("/api/users", json("POST", { username, password, role }));
      formNote("ok", `Created ${username}.`);
      $("u-name").value = ""; $("u-pass").value = ""; $("u-role").value = "user";
      await load();
    } catch (ex) { formNote("err", ex.message); }
    busy(btn, false);
  };
}
