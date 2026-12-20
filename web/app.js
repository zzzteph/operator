// operator UI — vanilla, no build step. Every list is fetched one server-paginated
// page at a time with a total count, so the DOM never holds more than ~50 rows and
// the page stays quick whether a session has 10 endpoints or 10,000.

let authed = false;
const api = async (path, opts) => {
  const r = await fetch(path, opts);
  if (r.status === 401) { authed = false; showLogin(); throw new Error("auth required"); }
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.statusText);
  return r.json();
};
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const view = document.getElementById("view");
const fmtCost = (u) => (u ? "$" + Number(u).toFixed(4) : "$0");
const num = (n) => Number(n || 0).toLocaleString("en-US");
const debounce = (fn, ms = 250) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };

api("/api/version").then((v) => (document.getElementById("version").textContent = v.version)).catch(() => {});

// ---------------- auth ----------------
function setNav(on) {
  const end = document.getElementById("nav-end");
  if (!end) return;
  end.innerHTML = on ? `
    <a class="navbar-item" href="#/profiles">Profiles</a>
    <div class="navbar-item"><a class="button is-small is-link" href="#/new">New session</a></div>
    <div class="navbar-item"><a class="button is-small is-light" id="nav-logout">Log out</a></div>` : "";
  const lo = document.getElementById("nav-logout");
  if (lo) lo.onclick = async () => { try { await fetch("/api/logout", { method: "POST" }); } catch {} authed = false; showLogin(); };
}
function showLogin(msg) {
  if (sse) { sse.close(); sse = null; }
  setNav(false);
  view.innerHTML = `
  <div class="form-page" style="max-width:380px;margin-top:7vh">
    <h1 class="title is-4 has-text-centered">operator</h1>
    <p class="muted has-text-centered mb-4">Sign in to continue.</p>
    <div class="box">
      <div class="field"><label class="label">User</label>
        <input class="input" id="l-user" value="admin" autocomplete="username"></div>
      <div class="field"><label class="label">Password</label>
        <input class="input" id="l-pass" type="password" autocomplete="current-password" placeholder="••••••••"></div>
      <button class="button is-link is-fullwidth mt-2" id="l-go">Sign in</button>
      <p class="note-err mt-3 has-text-centered" id="l-err">${msg ? esc(msg) : ""}</p>
    </div>
  </div>`;
  const submit = async () => {
    const err = document.getElementById("l-err"); err.textContent = "";
    try {
      const r = await fetch("/api/login", { method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ user: val("l-user"), password: document.getElementById("l-pass").value }) });
      if (!r.ok) { err.textContent = (await r.json().catch(() => ({}))).error || "login failed"; return; }
      authed = true; setNav(true); location.hash = "#/"; route();
    } catch (e) { err.textContent = e.message; }
  };
  document.getElementById("l-go").onclick = submit;
  document.getElementById("l-pass").onkeydown = (e) => { if (e.key === "Enter") submit(); };
}

// ---------------- router ----------------
window.addEventListener("hashchange", () => { if (authed) route(); });
window.addEventListener("DOMContentLoaded", boot);
async function boot() {
  try { await api("/api/me"); authed = true; setNav(true); route(); }
  catch { /* 401 already showed the login screen */ }
}
function route() {
  const h = location.hash.slice(1) || "/";
  if (h === "/" || h === "") return listSessions();
  if (h === "/new") return newSession();
  if (h === "/profiles") return profilesView();
  const m = h.match(/^\/s\/([^/?]+)/);
  if (m) return sessionView(m[1]);
  listSessions();
}

// ---------------- sessions list ----------------
async function listSessions() {
  const rows = await api("/api/sessions");
  view.innerHTML = `
    <h1 class="title is-4">Sessions</h1>
    ${rows.length ? "" : `<p class="muted">No sessions yet. <a href="#/new">Start one</a>.</p>`}
    <div class="columns is-multiline">
      ${rows.map((s) => `
        <div class="column is-4">
          <a class="box clickable" href="#/s/${s.id}">
            <div class="is-flex is-justify-content-space-between">
              <strong>${esc(s.title)}</strong>
              ${statusTag(s.status)}
            </div>
            <p class="muted mt-1">${esc(s.goal_kind)} · <span class="cost">${fmtCost(s.cost_usd)}</span></p>
            <p class="mono mt-1" style="font-size:.75rem">${esc(s.goal_text).slice(0, 90)}</p>
          </a>
        </div>`).join("")}
    </div>`;
}

// ---------------- new session ----------------
async function newSession() {
  const profiles = await api("/api/profiles").catch(() => []);
  view.innerHTML = `
  <div class="form-page">
  <h1 class="title is-4">New session</h1>
  <div class="box">
    <div class="field"><label class="label">Profile</label>
      <div class="is-flex" style="gap:.5rem;align-items:center">
        <div class="select is-fullwidth"><select id="f-profile">
          <option value="">— choose a profile to prefill model & type —</option>
          ${profiles.map((p) => `<option value="${p.id}">${esc(p.name)}</option>`).join("")}
        </select></div>
        <a class="button is-light" href="#/profiles">Manage</a>
      </div>
      <p class="help">${profiles.length ? "Pick a profile and the fields below fill in. You can still tweak them." : "No profiles yet — <a href='#/profiles'>set one up</a> so next time you just pick it."}</p>
    </div>
    <hr>
    <div class="field"><label class="label">Title</label>
      <input class="input" id="f-title" placeholder="acme bug bounty"></div>
    <div class="field"><label class="label">Goal</label>
      <textarea class="textarea" id="f-goal" rows="2" placeholder="Find and chain vulns on the in-scope apps."></textarea></div>
    <div class="field is-grouped">
      <div class="control"><label class="label">Type</label>
        <div class="select"><select id="f-kind"><option value="bugbounty">bug bounty</option><option value="ctf">CTF</option></select></div></div>
    </div>
    <div class="field"><label class="label">Scope <span class="muted">(one per line — a domain covers all its subdomains)</span></label>
      <textarea class="textarea mono" id="f-scope" rows="4" placeholder="example.com&#10;api.example.com&#10;10.0.0.0/24"></textarea></div>
    <div class="field"><label class="label">Context <span class="muted">(optional — creds, test cards, logins, notes the agent may use)</span></label>
      <textarea class="textarea" id="f-context" rows="3" placeholder="alice@example.com / Passw0rd!  (standard user)&#10;test card 4111 1111 1111 1111"></textarea></div>
    <hr>
    <p class="label">Model <span class="muted">(prefilled from the profile — override if you like)</span></p>
    <div class="field is-grouped">
      <div class="control is-expanded"><input class="input" id="f-base" placeholder="https://api.deepseek.com/v1"></div>
      <div class="control is-expanded"><input class="input mono" id="f-model" placeholder="deepseek-chat"></div>
    </div>
    <p class="help">The key comes from the chosen profile. With no profile, operator falls back to <span class="mono">OPERATOR_PROVIDER_KEY</span>. Keys are never shown in the browser.</p>
    <hr>
    <p class="label">Extra MCP servers <span class="muted">(optional — give the agent more tools for this run)</span></p>
    <div id="f-mcp" class="mcp-editor"></div>
    <p class="help">local runs a command (e.g. <span class="mono">bunx my-mcp-server</span>); remote is an MCP URL. The recorder is always attached.</p>
    <div class="field mt-4"><button class="button is-link" id="f-go">Create</button>
      <a class="button is-light" href="#/">Cancel</a>
      <span class="note-err ml-2" id="f-err"></span></div>
  </div>
  </div>`;
  const mcp = mcpEditor("f-mcp");
  document.getElementById("f-profile").onchange = (e) => {
    const p = profiles.find((x) => x.id === e.target.value);
    if (!p) return;
    document.getElementById("f-base").value = p.base_url || "";
    document.getElementById("f-model").value = p.model || "";
    document.getElementById("f-kind").value = p.goal_kind || "bugbounty";
    mcp.set(JSON.parse(p.mcp_json || "[]"));
  };
  document.getElementById("f-go").onclick = async () => {
    try {
      const body = {
        title: val("f-title"), goalText: val("f-goal"), goalKind: val("f-kind"),
        scope: val("f-scope").split("\n").map((x) => x.trim()).filter(Boolean),
        profileId: val("f-profile") || undefined,
        context: document.getElementById("f-context").value,
        baseUrl: val("f-base"), model: val("f-model"),
        mcp: mcp.get(),
      };
      const { id } = await api("/api/sessions", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
      location.hash = "/s/" + id;
    } catch (e) { document.getElementById("f-err").textContent = e.message; }
  };
}
const val = (id) => document.getElementById(id).value.trim();

// A small repeatable editor for custom MCP servers, shared by New session and
// Profiles. Each row is a name, a type (local command / remote url) and one value;
// .get() returns the structured array the API expects, .set() loads one in.
function mcpEditor(mountId) {
  const mount = document.getElementById(mountId);
  mount.innerHTML = `<div class="mcp-rows"></div>
    <button type="button" class="button is-small is-light" id="${mountId}-add">+ add MCP server</button>`;
  const rowsEl = mount.querySelector(".mcp-rows");
  const addRow = (m = {}) => {
    const remote = m.type === "remote";
    const row = document.createElement("div");
    row.className = "mcp-row";
    row.innerHTML = `
      <input class="input is-small mcp-name" placeholder="name" value="${esc(m.name || "")}">
      <div class="select is-small"><select class="mcp-type">
        <option value="local" ${remote ? "" : "selected"}>local · command</option>
        <option value="remote" ${remote ? "selected" : ""}>remote · url</option>
      </select></div>
      <input class="input is-small mono mcp-val" value="${esc(remote ? (m.url || "") : (m.command || []).join(" "))}"
        placeholder="${remote ? "https://mcp.example.com/sse" : "bunx my-mcp-server --flag"}">
      <button type="button" class="button is-small mcp-del" title="remove">✕</button>`;
    row.querySelector(".mcp-del").onclick = () => row.remove();
    row.querySelector(".mcp-type").onchange = (e) =>
      (row.querySelector(".mcp-val").placeholder = e.target.value === "remote" ? "https://mcp.example.com/sse" : "bunx my-mcp-server --flag");
    rowsEl.appendChild(row);
  };
  document.getElementById(`${mountId}-add`).onclick = () => addRow();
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
const PROVIDERS = [
  { id: "custom",   label: "OpenAI-compatible (custom)", base: "",                                                  model: "" },
  { id: "deepseek", label: "DeepSeek",                   base: "https://api.deepseek.com/v1",                       model: "deepseek-chat" },
  { id: "qwen",     label: "Qwen · DashScope",           base: "https://dashscope.aliyuncs.com/compatible-mode/v1", model: "qwen-max" },
  { id: "glm",      label: "GLM · Zhipu",                base: "https://open.bigmodel.cn/api/paas/v4",              model: "glm-4" },
  { id: "kimi",     label: "Kimi · Moonshot",            base: "https://api.moonshot.cn/v1",                        model: "moonshot-v1-8k" },
];
async function profilesView() {
  const rows = await api("/api/profiles").catch(() => []);
  view.innerHTML = `
  <div class="is-flex is-justify-content-space-between is-align-items-center">
    <h1 class="title is-4 mb-0">Profiles</h1><a href="#/new" class="muted">new session →</a>
  </div>
  <p class="muted mt-1 mb-4">A profile is a provider endpoint, an API key and a model, saved once and verified against the live endpoint. Pick it when you start a session — it fills in the model and brings its key, which never leaves the server.</p>
  <div class="columns">
    <div class="column is-6"><div id="prof-list"></div></div>
    <div class="column is-6">
      <div class="box">
        <p class="label">New profile</p>
        <div class="field"><label class="label is-small">Name</label>
          <input class="input" id="p-name" placeholder="DeepSeek · cheap"></div>
        <div class="field"><label class="label is-small">Type</label>
          <div class="select is-fullwidth"><select id="p-type">
            ${PROVIDERS.map((pv) => `<option value="${pv.id}">${esc(pv.label)}</option>`).join("")}
          </select></div></div>
        <div class="field"><label class="label is-small">URL <span class="muted">(OpenAI-compatible base)</span></label>
          <input class="input mono" id="p-base" placeholder="https://api.deepseek.com/v1"></div>
        <div class="field"><label class="label is-small">API key</label>
          <input class="input mono" id="p-key" type="password" placeholder="sk-…" autocomplete="off"></div>
        <div class="field"><label class="label is-small">Model</label>
          <input class="input mono" id="p-model" placeholder="deepseek-chat"></div>
        <p class="label is-small mt-2">MCP servers <span class="muted">(optional)</span></p>
        <div id="p-mcp" class="mcp-editor"></div>
        <div class="field is-grouped mt-3">
          <p class="control"><button class="button is-light is-small" id="p-test">Test connection</button></p>
          <p class="control"><button class="button is-link is-small" id="p-save">Verify &amp; save</button></p>
        </div>
        <p class="note-busy" id="p-note"></p>
      </div>
    </div>
  </div>`;
  const list = document.getElementById("prof-list");
  const mcp = mcpEditor("p-mcp");
  const note = document.getElementById("p-note");
  const typeSel = document.getElementById("p-type");
  const setNote = (cls, msg) => { note.className = cls; note.textContent = msg; };
  typeSel.onchange = () => {
    const pv = PROVIDERS.find((x) => x.id === typeSel.value); if (!pv) return;
    document.getElementById("p-base").value = pv.base;
    document.getElementById("p-model").value = pv.model;
  };
  const paint = (rows) => {
    list.innerHTML = rows.length ? rows.map((p) => {
      const servers = JSON.parse(p.mcp_json || "[]");
      const bits = [esc(p.provider_type || "custom"), esc(p.model) || "<span class='muted'>no model</span>"];
      if (servers.length) bits.push(`${servers.length} MCP`);
      const badges = `${p.has_key ? `<span class="tag st-proposed">key set</span>` : `<span class="tag st-abandoned">no key</span>`} `
        + `${p.verified_at ? `<span class="tag st-confirmed">✓ verified</span>` : `<span class="tag st-testing">unverified</span>`}`;
      return `<div class="hpanel"><div class="hpanel-head" style="cursor:default">
        <div class="hp-main"><div class="hp-title">${esc(p.name)}</div>
          <div class="hp-peek">${bits.join(" · ")}</div>
          <div class="hp-peek mono">${esc(p.base_url) || "<span class='muted'>no endpoint</span>"}</div>
          <div class="mt-2">${badges}</div></div>
        <div class="is-flex" style="gap:.35rem">
          <button class="button is-small is-light retest" data-id="${p.id}" data-base="${esc(p.base_url)}" data-model="${esc(p.model)}" title="re-test with the stored key"${p.has_key ? "" : " disabled"}>Test</button>
          <button class="button is-small is-light del" data-id="${p.id}">Delete</button></div>
        </div></div>`;
    }).join("") : `<p class="muted">No profiles yet.</p>`;
    list.querySelectorAll(".del").forEach((btn) => (btn.onclick = async () => {
      await api(`/api/profiles/${btn.dataset.id}`, { method: "DELETE" });
      paint(await api("/api/profiles"));
    }));
    list.querySelectorAll(".retest").forEach((btn) => (btn.onclick = async () => {
      btn.classList.add("is-loading"); setNote("note-busy", "testing stored key…");
      try {
        const r = await api("/api/profiles/verify", { method: "POST", headers: { "content-type": "application/json" },
          body: JSON.stringify({ profileId: btn.dataset.id, baseUrl: btn.dataset.base, model: btn.dataset.model }) });
        setNote(r.ok ? "note-ok" : "note-err", r.ok ? `works — ${r.detail || "reached the model"}` : `failed — ${r.error}`);
      } catch (e) { setNote("note-err", e.message); }
      btn.classList.remove("is-loading");
    }));
  };
  paint(rows);

  const formVals = () => ({
    name: val("p-name"), providerType: typeSel.value, baseUrl: val("p-base"),
    apiKey: document.getElementById("p-key").value.trim(), model: val("p-model"), mcp: mcp.get(),
  });
  document.getElementById("p-test").onclick = async () => {
    const v = formVals(); const btn = document.getElementById("p-test");
    btn.classList.add("is-loading"); setNote("note-busy", "testing…");
    try {
      const r = await api("/api/profiles/verify", { method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ baseUrl: v.baseUrl, apiKey: v.apiKey, model: v.model }) });
      setNote(r.ok ? "note-ok" : "note-err", r.ok ? `works — ${r.detail || "reached the model"}` : `failed — ${r.error}`);
    } catch (e) { setNote("note-err", e.message); }
    btn.classList.remove("is-loading");
  };
  document.getElementById("p-save").onclick = async () => {
    const v = formVals(); const btn = document.getElementById("p-save");
    if (!v.name) return setNote("note-err", "name is required");
    btn.classList.add("is-loading"); setNote("note-busy", v.apiKey ? "verifying & saving…" : "saving…");
    try {
      await api("/api/profiles", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(v) });
      ["p-name", "p-base", "p-key", "p-model"].forEach((id) => (document.getElementById(id).value = ""));
      typeSel.value = "custom"; mcp.set([]);
      setNote("note-ok", "saved" + (v.apiKey ? " & verified" : ""));
      paint(await api("/api/profiles"));
    } catch (e) { setNote("note-err", e.message); }
    btn.classList.remove("is-loading");
  };
}

// ---------------- session view ----------------
let sse = null, cur = null;
async function sessionView(id) {
  if (sse) { sse.close(); sse = null; }
  const tab = new URLSearchParams(location.hash.split("?")[1] || "").get("tab") || "hypotheses";
  const { session, counts } = await api(`/api/sessions/${id}`);
  cur = { id, session, counts, tab };
  view.innerHTML = `
    <div class="session-head py-3 mb-4">
      <div class="is-flex is-justify-content-space-between is-align-items-center">
        <div>
          <a href="#/" class="muted">← sessions</a>
          <h1 class="title is-4 mb-1">${esc(session.title)} ${statusTag(session.status)}</h1>
          <div id="scope-chips"></div>
        </div>
        <div class="has-text-right">
          <div class="cost"><strong>${fmtCost(session.cost_usd)}</strong>
            <span class="muted">· ${num(session.tokens_in + session.tokens_out)} tok · ${num(session.steps)} steps</span></div>
          <div class="mt-2" id="run-btns"></div>
        </div>
      </div>
      <div class="tabs is-boxed mb-0 mt-3"><ul id="tabs"></ul></div>
    </div>
    <div id="tab-body"></div>`;
  renderScope();
  renderRunBtns();
  renderTabs();
  renderTab();
  sse = new EventSource(`/api/sessions/${id}/stream`);
  sse.onmessage = (ev) => {
    const d = JSON.parse(ev.data);
    cur.session = d.session; cur.counts = d.counts;
    const costEl = view.querySelector(".cost");
    if (costEl) costEl.innerHTML = `<strong>${fmtCost(d.session.cost_usd)}</strong> <span class="muted">· ${num(d.session.tokens_in + d.session.tokens_out)} tok · ${num(d.session.steps)} steps</span>`;
    renderTabs(); renderRunBtns();
    if (cur.tab === "hypotheses" || cur.tab === "activity") liveRefresh();
  };
}

function tabsDef() {
  const c = cur.counts;
  return [
    ["hypotheses", `Hypotheses (${num(c.hypotheses)})`],
    ["findings", `Findings (${num(c.findings)})`],
    ["endpoints", `Endpoints (${num(c.assets)})`],
    ["chains", `Chains (${num(c.chains)})`],
    ["activity", "Activity"],
  ];
}
function renderTabs() {
  const ul = document.getElementById("tabs"); if (!ul) return;
  ul.innerHTML = tabsDef().map(([k, label]) =>
    `<li class="${cur.tab === k ? "is-active" : ""}"><a data-tab="${k}">${label}</a></li>`).join("");
  ul.querySelectorAll("a").forEach((a) => (a.onclick = () => { cur.tab = a.dataset.tab; location.hash = `/s/${cur.id}?tab=${cur.tab}`; renderTabs(); renderTab(); }));
}
function renderRunBtns() {
  const el = document.getElementById("run-btns"); if (!el) return;
  const running = cur.session.status === "running";
  el.innerHTML = running
    ? `<button class="button is-small is-danger" id="b-stop">Stop</button>`
    : `<button class="button is-small is-link" id="b-start">Start</button>
       <button class="button is-small is-light" id="b-demo" title="load demo data to test the UI at scale">Demo data</button>`;
  const stop = document.getElementById("b-stop"); if (stop) stop.onclick = () => api(`/api/sessions/${cur.id}/stop`, { method: "POST" });
  const start = document.getElementById("b-start"); if (start) start.onclick = async () => {
    try { await api(`/api/sessions/${cur.id}/start`, { method: "POST" }); } catch (e) { alert(e.message); }
  };
  const demo = document.getElementById("b-demo"); if (demo) demo.onclick = async () => {
    const n = +prompt("How many demo endpoints? (tests scale)", "10000") || 0;
    if (!n) return; demo.classList.add("is-loading");
    await api(`/api/sessions/${cur.id}/demo`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ n }) });
    demo.classList.remove("is-loading"); sessionView(cur.id);
  };
}
function renderScope() {
  const el = document.getElementById("scope-chips"); if (!el) return;
  const scope = JSON.parse(cur.session.scope_json || "[]");
  let mcp = [];
  try { mcp = JSON.parse(cur.session.config_json || "{}").mcp || []; } catch {}
  el.innerHTML = scope.map((e) => `<span class="tag scope-chip" title="${esc(e.value)}">${esc(e.value)}</span>`).join(" ")
    + ` <a class="tag edit-chip clickable" id="edit-scope">edit</a>`
    + mcp.map((m) => `<span class="tag scope-chip mcp" title="${esc(m.type)} MCP">⚙ ${esc(m.name)}</span>`).join(" ");
  document.getElementById("edit-scope").onclick = async () => {
    const next = prompt("Scope (one per line):", scope.map((e) => e.value).join("\n"));
    if (next == null) return;
    await api(`/api/sessions/${cur.id}/scope`, { method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify({ scope: next.split("\n") }) });
    sessionView(cur.id);
  };
}

function renderTab() {
  const b = document.getElementById("tab-body");
  if (cur.tab === "hypotheses") return renderHypotheses(b);
  if (cur.tab === "findings") return renderTable(b, "findings", findingsCols, severityFacets(), { key: "severity", dir: "desc" });
  if (cur.tab === "endpoints") return renderTable(b, "assets", assetCols, kindFacets(), { key: "value", dir: "asc" });
  if (cur.tab === "chains") return renderChains(b);
  if (cur.tab === "activity") return renderActivity(b);
}
let liveRefresh = () => {};

// ---- hypotheses: one list of panels. Filter by status, search, page. A panel
// shows status + confidence + a one-line peek; click it to expand rationale and
// evidence inline (no popups). Everything we show is already in the row, so a
// click costs no request and the DOM still holds at most one page of panels.
const HSTATUS = ["proposed", "testing", "confirmed", "refuted", "abandoned"];
const expanded = new Set(); // hypothesis ids currently open, kept across live refresh
const HYP_SORTS = [["confidence", "Confidence"], ["status", "Status"], ["title", "Title"], ["updated", "Updated"], ["created", "Created"]];
function renderHypotheses(b) {
  const state = { q: "", status: "", offset: 0, limit: 20, sort: "confidence", dir: "desc" };
  b.innerHTML = `
    <div class="is-flex is-align-items-center mb-3" style="gap:1rem;flex-wrap:wrap">
      <input class="input" style="max-width:280px" id="h-q" placeholder="search title or rationale…">
      <div class="facets" id="h-facets"></div>
      <div class="sortbar ml-auto">
        <span class="muted is-size-7">sort</span>
        <div class="select is-small"><select id="h-sort">
          ${HYP_SORTS.map(([k, label]) => `<option value="${k}">${label}</option>`).join("")}
        </select></div>
        <button class="button is-small" id="h-dir" title="toggle direction"></button>
      </div>
    </div>
    <div id="h-list"></div>
    <div class="pager mt-3"><button class="button is-small" id="h-prev">‹ Prev</button>
      <span id="h-info" class="muted"></span>
      <button class="button is-small" id="h-next">Next ›</button></div>`;
  const facets = () => {
    const c = cur.counts.hypothesesByStatus || {};
    const total = Object.values(c).reduce((a, n) => a + n, 0);
    const chip = (v, label, n) =>
      `<span class="tag st-chip ${v ? "st-" + v : "is-light"} ${state.status === v ? "active" : ""}" data-v="${v}">${label} <span class="ml-1 muted">${num(n)}</span></span>`;
    return chip("", "all", total) + HSTATUS.map((s) => chip(s, s, c[s] || 0)).join("");
  };
  const paintFacets = () => {
    const el = document.getElementById("h-facets"); if (!el) return;
    el.innerHTML = facets();
    el.querySelectorAll(".tag").forEach((t) => (t.onclick = () => {
      state.status = t.dataset.v; state.offset = 0; load();
    }));
  };
  const paintDir = () => {
    const btn = document.getElementById("h-dir"); if (!btn) return;
    btn.textContent = state.dir === "asc" ? "↑ asc" : "↓ desc";
  };
  const load = async () => {
    const qs = new URLSearchParams({ limit: state.limit, offset: state.offset, sort: state.sort, dir: state.dir });
    if (state.q) qs.set("q", state.q);
    if (state.status) qs.set("status", state.status);
    const r = await api(`/api/sessions/${cur.id}/hypotheses?${qs}`);
    const list = document.getElementById("h-list"); if (!list) return;
    list.innerHTML = r.rows.map(hypPanel).join("")
      || `<p class="muted has-text-centered p-5">No hypotheses ${state.q || state.status ? "match that filter" : "yet"}.</p>`;
    list.querySelectorAll(".hpanel-head").forEach((head) => (head.onclick = () => {
      const panel = head.parentElement, id = panel.dataset.id;
      panel.classList.toggle("open");
      panel.classList.contains("open") ? expanded.add(id) : expanded.delete(id);
    }));
    const from = r.total ? r.offset + 1 : 0, to = Math.min(r.offset + r.limit, r.total);
    document.getElementById("h-info").textContent = `${num(from)}–${num(to)} of ${num(r.total)}`;
    document.getElementById("h-prev").disabled = r.offset <= 0;
    document.getElementById("h-next").disabled = to >= r.total;
    paintFacets();
  };
  document.getElementById("h-q").oninput = debounce((e) => { state.q = e.target.value.trim(); state.offset = 0; load(); });
  document.getElementById("h-prev").onclick = () => { state.offset = Math.max(0, state.offset - state.limit); load(); };
  document.getElementById("h-next").onclick = () => { state.offset += state.limit; load(); };
  document.getElementById("h-sort").onchange = (e) => {
    state.sort = e.target.value;
    // default each column to its most useful direction on first pick
    state.dir = state.sort === "title" ? "asc" : "desc";
    state.offset = 0; paintDir(); load();
  };
  document.getElementById("h-dir").onclick = () => { state.dir = state.dir === "asc" ? "desc" : "asc"; state.offset = 0; paintDir(); load(); };
  liveRefresh = debounce(load, 400);
  paintDir();
  paintFacets();
  load();
}
function hypPanel(h) {
  const ev = JSON.parse(h.evidence_json || "[]");
  const conf = h.confidence == null ? null : Math.max(0, Math.min(100, h.confidence));
  const lvl = conf == null ? "" : conf >= 70 ? "conf-hi" : conf >= 40 ? "conf-mid" : "conf-lo";
  const peek = esc(h.rationale).slice(0, 150) || "no rationale yet";
  return `<div class="hpanel ${expanded.has(h.id) ? "open" : ""}" data-id="${h.id}">
    <div class="hpanel-head">
      <span class="chev">▸</span>
      <span class="tag st-${h.status}">${h.status}</span>
      <div class="hp-main"><div class="hp-title">${esc(h.title)}</div>
        <div class="hp-peek">${peek}</div></div>
      ${conf == null ? `<span class="muted is-size-7">—</span>` : `
        <div class="conf ${lvl}" title="confidence">
          <div class="conf-track"><div class="conf-fill" style="width:${conf}%"></div></div>
          <span class="conf-num">${conf}%</span></div>`}
    </div>
    <div class="hpanel-body">
      <p class="hp-label">Rationale</p>
      <p>${esc(h.rationale) || "<span class='muted'>none</span>"}</p>
      <p class="hp-label mt-3">Evidence <span class="muted">(${ev.length})</span></p>
      ${ev.length ? `<ul class="ev">${ev.map((e) => `<li class="mono">${esc(e)}</li>`).join("")}</ul>` : `<p class="muted">none recorded yet</p>`}
      <p class="muted mt-3 mono" style="font-size:.7rem">${esc(h.id)}</p>
    </div>
  </div>`;
}

// ---- generic filtered + sorted + paginated table (findings / endpoints) ----
// Columns with a `sort` key are clickable headers: first click sorts by that
// column (its natural direction), a second click flips the direction. Sorting is
// server-side, so it orders the whole set, not just the page in the DOM.
function renderTable(b, kind, cols, facets, defaultSort) {
  const state = { q: "", filter: "", offset: 0, limit: 50, sort: defaultSort.key, dir: defaultSort.dir };
  b.innerHTML = `
    <div class="is-flex is-align-items-center mb-3" style="gap:1rem;flex-wrap:wrap">
      <input class="input" style="max-width:320px" id="t-q" placeholder="search…">
      <div class="facets" id="t-facets"></div>
    </div>
    <div class="rows-wrap"><table class="table is-fullwidth is-hoverable" style="margin:0">
      <thead id="t-head"></thead>
      <tbody id="t-rows"></tbody></table></div>
    <div class="pager mt-3"><button class="button is-small" id="t-prev">‹ Prev</button>
      <span id="t-info" class="muted"></span>
      <button class="button is-small" id="t-next">Next ›</button></div>`;
  document.getElementById("t-facets").innerHTML = facets.map((f) =>
    `<span class="tag ${f.cls}" data-v="${f.v}">${f.label}${f.count != null ? ` <span class="ml-1 muted">${num(f.count)}</span>` : ""}</span>`).join("");
  const paintHead = () => {
    document.getElementById("t-head").innerHTML = `<tr>${cols.map((c, i) => {
      if (!c.sort) return `<th>${c.h}</th>`;
      const on = state.sort === c.sort;
      return `<th class="sortable ${on ? "sorted" : ""}" data-i="${i}">${c.h}<span class="arr">${on ? (state.dir === "asc" ? "↑" : "↓") : "↕"}</span></th>`;
    }).join("")}</tr>`;
    document.querySelectorAll("#t-head .sortable").forEach((th) => (th.onclick = () => {
      const c = cols[+th.dataset.i];
      if (state.sort === c.sort) state.dir = state.dir === "asc" ? "desc" : "asc";
      else { state.sort = c.sort; state.dir = c.dir || "desc"; }
      state.offset = 0; paintHead(); load();
    }));
  };
  const load = async () => {
    const qs = new URLSearchParams({ limit: state.limit, offset: state.offset, sort: state.sort, dir: state.dir });
    if (state.q) qs.set("q", state.q);
    if (state.filter) qs.set(facets.param, state.filter);
    const r = await api(`/api/sessions/${cur.id}/${kind}?${qs}`);
    document.getElementById("t-rows").innerHTML = r.rows.map((row) => `<tr>${cols.map((c) => `<td>${c.c(row)}</td>`).join("")}</tr>`).join("")
      || `<tr><td colspan="${cols.length}" class="muted has-text-centered p-4">nothing matches</td></tr>`;
    const from = r.total ? r.offset + 1 : 0, to = Math.min(r.offset + r.limit, r.total);
    document.getElementById("t-info").textContent = `${num(from)}–${num(to)} of ${num(r.total)}`;
    document.getElementById("t-prev").disabled = r.offset <= 0;
    document.getElementById("t-next").disabled = to >= r.total;
    state.total = r.total;
  };
  document.getElementById("t-q").oninput = debounce((e) => { state.q = e.target.value.trim(); state.offset = 0; load(); });
  document.getElementById("t-prev").onclick = () => { state.offset = Math.max(0, state.offset - state.limit); load(); };
  document.getElementById("t-next").onclick = () => { state.offset += state.limit; load(); };
  b.querySelectorAll("#t-facets .tag").forEach((t) => (t.onclick = () => {
    state.filter = state.filter === t.dataset.v ? "" : t.dataset.v; state.offset = 0;
    b.querySelectorAll("#t-facets .tag").forEach((x) => x.classList.toggle("active", x.dataset.v === state.filter && state.filter));
    load();
  }));
  paintHead();
  load();
}
const findingsCols = [
  { h: "Sev", sort: "severity", dir: "desc", c: (r) => severityTag(r.severity) },
  { h: "Detail", sort: "detail", dir: "asc", c: (r) => esc(r.detail) },
  { h: "When", sort: "created", dir: "desc", c: (r) => new Date(r.created_at).toLocaleTimeString() },
];
const assetCols = [
  { h: "Kind", sort: "kind", dir: "asc", c: (r) => `<span class="tag is-light">${esc(r.kind)}</span>` },
  { h: "Value", sort: "value", dir: "asc", c: (r) => `<span class="url">${esc(r.value)}</span>` },
];
function severityFacets() {
  const c = cur.counts.findingsBySeverity || {};
  const f = ["critical", "high", "medium", "low", "info"].map((s) => ({ v: s, label: s, cls: "sev-" + s, count: c[s] || 0 }));
  f.param = "severity"; return f;
}
function kindFacets() {
  const c = cur.counts.assetsByKind || {};
  const f = ["endpoint", "host", "url", "param"].map((k) => ({ v: k, label: k, cls: "is-light", count: c[k] || 0 }));
  f.param = "kind"; return f;
}

// ---- chains: each attack chain is its own panel. The header states the impact;
// click to expand the ordered steps and the hypotheses it links (no popups).
async function renderChains(b) {
  const rows = await api(`/api/sessions/${cur.id}/chains`);
  b.innerHTML = `<p class="muted mb-3">${rows.length
    ? `${num(rows.length)} chain${rows.length > 1 ? "s" : ""} — click one to see how it's built.`
    : "No chains yet. A chain appears when the agent strings findings into one path to impact."}</p>
    <div id="ch-list">${rows.map(chainPanel).join("")}</div>`;
  b.querySelectorAll(".hpanel-head").forEach((head) => (head.onclick = () => head.parentElement.classList.toggle("open")));
}
function chainPanel(c, i) {
  const steps = JSON.parse(c.steps_json || "[]");
  const links = JSON.parse(c.hypothesis_ids_json || "[]");
  return `<div class="hpanel chain" data-id="${c.id}">
    <div class="hpanel-head">
      <span class="chev">▸</span>
      <span class="tag is-danger is-light">chain ${i + 1}</span>
      <div class="hp-main"><div class="hp-title">${esc(c.impact) || "chain"}</div>
        <div class="hp-peek">${num(steps.length)} step${steps.length === 1 ? "" : "s"}${links.length ? ` · ${num(links.length)} hypothesis link${links.length === 1 ? "" : "s"}` : ""}</div></div>
    </div>
    <div class="hpanel-body">
      <p class="hp-label">Steps</p>
      ${steps.length ? `<ol class="steps">${steps.map((s) => `<li>${esc(s)}</li>`).join("")}</ol>` : `<p class="muted">no steps recorded</p>`}
      ${links.length ? `<p class="hp-label mt-3">Linked hypotheses</p>
        <p class="mono" style="font-size:.72rem">${links.map(esc).join("<br>")}</p>` : ""}
    </div>
  </div>`;
}

async function renderActivity(b) {
  b.innerHTML = `
    <div class="is-flex is-align-items-center mb-3" style="gap:.75rem">
      <span class="muted">Full transcript is logged for later analysis.</span>
      <a class="button is-small" href="/api/sessions/${cur.id}/log.jsonl">Download log (.jsonl)</a>
      <a class="button is-small is-light" href="/api/sessions/${cur.id}/export.json">Export all (.json)</a>
    </div>
    <div class="rows-wrap"><table class="table is-fullwidth"><tbody id="act"></tbody></table></div>`;
  let cursor = 0;
  const load = async () => {
    const rows = await api(`/api/sessions/${cur.id}/events?after=${cursor}`);
    if (!rows.length && cursor) return;
    const body = document.getElementById("act"); if (!body) return;
    if (!cursor) body.innerHTML = "";
    for (const e of rows) {
      cursor = Math.max(cursor, e.id);
      const tr = document.createElement("tr");
      tr.innerHTML = `<td class="muted" style="width:90px">${new Date(e.ts).toLocaleTimeString()}</td>
        <td><span class="tag is-light">${esc(e.type)}</span></td>
        <td class="mono" style="font-size:.75rem">${esc(JSON.stringify(JSON.parse(e.payload_json)).slice(0, 160))}</td>`;
      body.prepend(tr);
    }
  };
  liveRefresh = debounce(load, 400);
  load();
}

// ---------------- bits ----------------
function statusTag(s) { return `<span class="tag st-${s}">${esc(s)}</span>`; }
function severityTag(s) { return `<span class="tag sev-${s}">${esc(s)}</span>`; }
