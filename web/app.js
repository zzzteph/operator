// operator UI — vanilla, no build step. Every list is fetched one server-paginated
// page at a time with a total count, so the DOM never holds more than ~50 rows and
// the page stays quick whether a session has 10 endpoints or 10,000.

const api = async (path, opts) => {
  const r = await fetch(path, opts);
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.statusText);
  return r.json();
};
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const view = document.getElementById("view");
const fmtCost = (u) => (u ? "$" + Number(u).toFixed(4) : "$0");
const num = (n) => Number(n || 0).toLocaleString("en-US");
const debounce = (fn, ms = 250) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };

api("/api/version").then((v) => (document.getElementById("version").textContent = v.version)).catch(() => {});

// ---------------- router ----------------
window.addEventListener("hashchange", route);
window.addEventListener("DOMContentLoaded", route);
function route() {
  const h = location.hash.slice(1) || "/";
  if (h === "/" || h === "") return listSessions();
  if (h === "/new") return newSession();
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
function newSession() {
  view.innerHTML = `
  <h1 class="title is-4">New session</h1>
  <div class="box" style="max-width:720px">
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
    <hr>
    <p class="label">Model <span class="muted">(any OpenAI-compatible endpoint)</span></p>
    <div class="field is-grouped">
      <div class="control is-expanded"><input class="input" id="f-base" placeholder="https://api.deepseek.com/v1"></div>
      <div class="control is-expanded"><input class="input mono" id="f-model" placeholder="deepseek-chat"></div>
    </div>
    <p class="help">The API key is set in the environment (OPERATOR_PROVIDER_KEY), never stored here or sent to the browser.</p>
    <div class="field is-grouped mt-3">
      <div class="control"><label class="label is-small">Max $</label><input class="input is-small" id="f-usd" type="number" step="0.5" placeholder="5"></div>
      <div class="control"><label class="label is-small">Max steps</label><input class="input is-small" id="f-steps" type="number" placeholder="200"></div>
    </div>
    <div class="field mt-4"><button class="button is-link" id="f-go">Create</button>
      <a class="button is-light" href="#/">Cancel</a>
      <span class="has-text-danger ml-2" id="f-err"></span></div>
  </div>`;
  document.getElementById("f-go").onclick = async () => {
    try {
      const body = {
        title: val("f-title"), goalText: val("f-goal"), goalKind: val("f-kind"),
        scope: val("f-scope").split("\n").map((x) => x.trim()).filter(Boolean),
        baseUrl: val("f-base"), model: val("f-model"),
        budget: { maxUsd: +val("f-usd") || undefined, maxSteps: +val("f-steps") || undefined },
      };
      const { id } = await api("/api/sessions", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
      location.hash = "/s/" + id;
    } catch (e) { document.getElementById("f-err").textContent = e.message; }
  };
}
const val = (id) => document.getElementById(id).value.trim();

// ---------------- session view ----------------
let sse = null, cur = null;
async function sessionView(id) {
  if (sse) { sse.close(); sse = null; }
  const tab = new URLSearchParams(location.hash.split("?")[1] || "").get("tab") || "board";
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
    if (cur.tab === "board" || cur.tab === "activity") liveRefresh();
  };
}

function tabsDef() {
  const c = cur.counts;
  return [
    ["board", `Hypotheses (${num(c.hypotheses)})`],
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
  el.innerHTML = scope.map((e) => `<span class="tag is-light scope-chip">${esc(e.value)}</span>`).join(" ")
    + ` <a class="tag is-link is-light clickable" id="edit-scope">edit</a>`;
  document.getElementById("edit-scope").onclick = async () => {
    const next = prompt("Scope (one per line):", scope.map((e) => e.value).join("\n"));
    if (next == null) return;
    await api(`/api/sessions/${cur.id}/scope`, { method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify({ scope: next.split("\n") }) });
    sessionView(cur.id);
  };
}

function renderTab() {
  const b = document.getElementById("tab-body");
  if (cur.tab === "board") return renderBoard(b);
  if (cur.tab === "findings") return renderTable(b, "findings", findingsCols, severityFacets());
  if (cur.tab === "endpoints") return renderTable(b, "assets", assetCols, kindFacets());
  if (cur.tab === "chains") return renderChains(b);
  if (cur.tab === "activity") return renderActivity(b);
}
let liveRefresh = () => {};

// ---- board: 5 status columns, each a capped page with a count badge ----
const STATUSES = ["proposed", "testing", "confirmed", "refuted", "abandoned"];
async function renderBoard(b) {
  b.innerHTML = `<div class="board">${STATUSES.map((s) => `
    <section class="col"><header><span class="tag st-${s}">${s}</span><span id="c-${s}" class="muted">0</span></header>
    <div class="body" id="col-${s}"></div></section>`).join("")}</div>`;
  const load = async () => {
    await Promise.all(STATUSES.map(async (s) => {
      const r = await api(`/api/sessions/${cur.id}/hypotheses?status=${s}&limit=25`);
      document.getElementById(`c-${s}`).textContent = num(r.total);
      document.getElementById(`col-${s}`).innerHTML =
        r.rows.map(hypCard).join("") +
        (r.total > r.rows.length ? `<p class="muted has-text-centered p-2">+${num(r.total - r.rows.length)} more — filter to see</p>` : "")
        || `<p class="muted p-2">none</p>`;
      document.querySelectorAll(`#col-${s} .hyp`).forEach((c) => (c.onclick = () => openHyp(c.dataset.id)));
    }));
  };
  liveRefresh = debounce(load, 400);
  load();
}
const hypCard = (h) => `<div class="hyp" data-id="${h.id}"><div class="t">${esc(h.title)}</div>
  <div class="r">${esc(h.rationale).slice(0, 110)}</div></div>`;

async function openHyp(hid) {
  const list = await api(`/api/sessions/${cur.id}/hypotheses?limit=500`);
  const h = list.rows.find((x) => x.id === hid); if (!h) return;
  const ev = JSON.parse(h.evidence_json || "[]");
  modal(`${esc(h.title)}`, `
    <p>${statusTag(h.status)}</p>
    <p class="mt-2">${esc(h.rationale) || "<span class='muted'>no rationale</span>"}</p>
    <h3 class="label mt-4">Evidence</h3>
    ${ev.length ? `<ul>${ev.map((e) => `<li class="mono">• ${esc(e)}</li>`).join("")}</ul>` : `<p class="muted">none yet</p>`}
    <p class="muted mt-3 mono" style="font-size:.7rem">${h.id}</p>`);
}

// ---- generic filtered + paginated table (findings / endpoints) ----
function renderTable(b, kind, cols, facets) {
  const state = { q: "", filter: "", offset: 0, limit: 50 };
  b.innerHTML = `
    <div class="is-flex is-align-items-center mb-3" style="gap:1rem;flex-wrap:wrap">
      <input class="input" style="max-width:320px" id="t-q" placeholder="search…">
      <div class="facets" id="t-facets"></div>
    </div>
    <div class="rows-wrap"><table class="table is-fullwidth is-hoverable" style="margin:0">
      <thead><tr>${cols.map((c) => `<th>${c.h}</th>`).join("")}</tr></thead>
      <tbody id="t-rows"></tbody></table></div>
    <div class="pager mt-3"><button class="button is-small" id="t-prev">‹ Prev</button>
      <span id="t-info" class="muted"></span>
      <button class="button is-small" id="t-next">Next ›</button></div>`;
  document.getElementById("t-facets").innerHTML = facets.map((f) =>
    `<span class="tag ${f.cls}" data-v="${f.v}">${f.label}${f.count != null ? ` <span class="ml-1 muted">${num(f.count)}</span>` : ""}</span>`).join("");
  const load = async () => {
    const qs = new URLSearchParams({ limit: state.limit, offset: state.offset });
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
  load();
}
const findingsCols = [
  { h: "Sev", c: (r) => severityTag(r.severity) },
  { h: "Detail", c: (r) => esc(r.detail) },
  { h: "When", c: (r) => new Date(r.created_at).toLocaleTimeString() },
];
const assetCols = [
  { h: "Kind", c: (r) => `<span class="tag is-light">${esc(r.kind)}</span>` },
  { h: "Value", c: (r) => `<span class="url">${esc(r.value)}</span>` },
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

async function renderChains(b) {
  const rows = await api(`/api/sessions/${cur.id}/chains`);
  b.innerHTML = rows.length ? rows.map((c) => {
    const steps = JSON.parse(c.steps_json || "[]");
    return `<div class="box"><p><strong>Impact:</strong> ${esc(c.impact)}</p>
      <ol class="mt-2">${steps.map((s) => `<li class="mono">${esc(s)}</li>`).join("")}</ol></div>`;
  }).join("") : `<p class="muted">No chains yet.</p>`;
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
function modal(title, html) {
  const m = document.createElement("div");
  m.className = "modal is-active";
  m.innerHTML = `<div class="modal-background"></div><div class="modal-card">
    <header class="modal-card-head"><p class="modal-card-title">${title}</p><button class="delete"></button></header>
    <section class="modal-card-body">${html}</section></div>`;
  const close = () => m.remove();
  m.querySelector(".delete").onclick = close; m.querySelector(".modal-background").onclick = close;
  document.body.appendChild(m);
}
