#!/usr/bin/env node
/**
 * browser-map.cjs — drive the installed Chromium to EXPLORE a web app, not just
 * fetch it. Operator's agent mostly curls targets, so a single-page-app returns
 * only a JS shell and the real attack surface stays invisible. This renders the
 * app, runs its JS, does a bounded same-origin crawl, and reports back what a
 * browser actually sees: the API calls the SPA fires, the forms, the in-app
 * routes, auth signals, console errors, and a screenshot per page.
 *
 * It is spawned by the recorder MCP's operator_browser_map tool (under bun),
 * never by a person, and prints one JSON object to stdout. All arguments come as
 * one JSON blob in argv[2]: { url, maxPages, waitMs, outDir }.
 *
 * Chromium is provided by the runtime: the shipped image has the system chromium
 * (CHROMIUM_PATH) + playwright-core; a dev box usually has full playwright with
 * its own bundled browser. We try both modules and launch whichever chromium we
 * can find. If neither is present it exits 0 with {ok:false,err:...} so the tool
 * can report a clean "no browser here" and the agent falls back to HTTP.
 */
const fs = require("fs");
const path = require("path");

function out(obj) { process.stdout.write(JSON.stringify(obj)); }

let chromium;
for (const mod of ["playwright", "playwright-core"]) {
  try { ({ chromium } = require(mod)); if (chromium) break; } catch { /* try the next */ }
}
if (!chromium) { out({ ok: false, err: "playwright not available in this runtime" }); process.exit(0); }

// The system chromium to drive, if one is installed (the image sets CHROMIUM_PATH).
// When none is found we launch with no executablePath, letting full playwright use
// its own bundled browser.
function pickChromium() {
  for (const p of [process.env.CHROMIUM_PATH, "/usr/bin/chromium-browser", "/usr/bin/chromium", "/usr/bin/google-chrome"]) {
    try { if (p && fs.existsSync(p)) return p; } catch { /* ignore */ }
  }
  return undefined;
}

const arg = (() => { try { return JSON.parse(process.argv[2] || "{}"); } catch { return {}; } })();
const ENTRY = String(arg.url || "");
const MAX_PAGES = Math.min(Math.max(parseInt(arg.maxPages, 10) || 6, 1), 15);
const WAIT_MS = Math.min(Math.max(parseInt(arg.waitMs, 10) || 1500, 200), 8000);
const OUT_DIR = String(arg.outDir || "/tmp");

if (!/^https?:\/\//i.test(ENTRY)) { out({ ok: false, err: "url must be absolute http(s)" }); process.exit(0); }

const sameOrigin = (u) => { try { return new URL(u).host === new URL(ENTRY).host; } catch { return false; } };
const norm = (u) => { try { const x = new URL(u); x.hash = ""; return x.toString(); } catch { return null; } };

// Pull a likely object id (numeric or uuid) out of an API path, with the segment
// before it as the type — seeds IDOR/BOLA testing (e.g. /api/orders/1001 -> orders#1001).
const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;
function objFromUrl(u) {
  try {
    const segs = new URL(u).pathname.split("/").filter(Boolean);
    for (let i = 0; i < segs.length; i++) {
      if (/^\d{2,}$/.test(segs[i]) || UUID.test(segs[i])) return { type: segs[i - 1] || "id", id: segs[i] };
    }
  } catch { /* ignore */ }
  return null;
}

(async () => {
  let browser;
  try {
    const launchOpts = { args: ["--no-sandbox", "--disable-dev-shm-usage"] };
    const execPath = pickChromium();
    if (execPath) launchOpts.executablePath = execPath;
    browser = await chromium.launch(launchOpts);
  } catch (e) {
    out({ ok: false, err: "could not launch chromium: " + String(e && e.message || e) }); process.exit(0);
  }
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, userAgent: "Mozilla/5.0 (operator browser-map)" });

  const api = new Map();            // method+path -> {method,url,status}
  const consoleErrors = [];
  const auth = { loginForm: false, tokenStored: false, saw401: false, authHeaderSent: false };

  ctx.on("request", (r) => {
    const t = r.resourceType();
    if (t === "xhr" || t === "fetch") {
      const key = r.method() + " " + norm(r.url());
      if (!api.has(key)) api.set(key, { method: r.method(), url: norm(r.url()) || r.url(), status: null });
      const h = r.headers();
      if (h["authorization"] || h["x-api-key"] || h["cookie"]) auth.authHeaderSent = true;
    }
  });
  ctx.on("response", (res) => {
    const st = res.status();
    if (st === 401 || st === 403) auth.saw401 = true;
    const key = res.request().method() + " " + norm(res.url());
    if (api.has(key)) api.get(key).status = st;
  });

  const visited = new Set();
  const queue = [norm(ENTRY)];
  const pages = [];
  const forms = [];
  const links = new Set();

  while (queue.length && pages.length < MAX_PAGES) {
    const url = queue.shift();
    if (!url || visited.has(url) || !sameOrigin(url)) continue;
    visited.add(url);
    const page = await ctx.newPage();
    page.on("console", (m) => { if (m.type() === "error" && consoleErrors.length < 25) consoleErrors.push(m.text().slice(0, 300)); });
    let status = null;
    try {
      const resp = await page.goto(url, { waitUntil: "domcontentloaded", timeout: 20000 });
      status = resp ? resp.status() : null;
      await page.waitForLoadState("networkidle", { timeout: WAIT_MS }).catch(() => {});
      await page.waitForTimeout(300);
    } catch (e) {
      pages.push({ url, title: null, status, shot: null, error: String(e && e.message || e).slice(0, 160) });
      await page.close(); continue;
    }
    const title = await page.title().catch(() => null);
    const finalUrl = norm(page.url()) || url;
    const shot = path.join(OUT_DIR, `shot-${pages.length + 1}.png`);
    try { await page.screenshot({ path: shot, fullPage: false }); } catch { /* keep going without a shot */ }

    // forms (login detection) + same-origin links + token-in-storage + the
    // rendered text/structure, so the (text-only) model can actually READ the
    // page a browser painted instead of staring at an empty JS shell.
    const scraped = await page.evaluate(() => {
      const forms = [...document.querySelectorAll("form")].slice(0, 10).map((f) => ({
        action: f.getAttribute("action") || "",
        method: (f.getAttribute("method") || "get").toUpperCase(),
        fields: [...f.querySelectorAll("input,select,textarea")].slice(0, 20).map((i) => ({ name: i.getAttribute("name") || "", type: i.getAttribute("type") || i.tagName.toLowerCase() })),
      }));
      const links = [...document.querySelectorAll("a[href]")].map((a) => a.href).slice(0, 200);
      let tokenStored = false;
      try { for (let i = 0; i < localStorage.length; i++) { const k = localStorage.key(i) || ""; if (/token|jwt|auth|session|access/i.test(k)) tokenStored = true; } } catch { /* ignore */ }
      // what the human sees: visible body text, section headings, and the labels
      // on buttons/menu items (the clickable surface a crawler of <a> misses).
      const clean = (s) => (s || "").replace(/[ \t]+/g, " ").replace(/\n\s*\n+/g, "\n").trim();
      const text = clean(document.body ? document.body.innerText : "").slice(0, 1500);
      const headings = [...document.querySelectorAll("h1,h2,h3")].map((h) => clean(h.innerText)).filter(Boolean).slice(0, 25);
      const controls = [...document.querySelectorAll("button,[role=button],nav a,[type=submit]")]
        .map((b) => clean(b.innerText || b.getAttribute("value") || b.getAttribute("aria-label"))).filter(Boolean).slice(0, 40);
      return { forms, links, tokenStored, text, headings, controls };
    }).catch(() => ({ forms: [], links: [], tokenStored: false, text: "", headings: [], controls: [] }));

    if (scraped.tokenStored) auth.tokenStored = true;
    for (const f of scraped.forms) {
      if (f.fields.some((x) => x.type === "password")) auth.loginForm = true;
      forms.push({ page: finalUrl, action: f.action, method: f.method, fields: f.fields });
    }
    for (const l of scraped.links) {
      const n = norm(l);
      if (n && sameOrigin(n)) { links.add(n); if (!visited.has(n) && queue.length + pages.length < MAX_PAGES) queue.push(n); }
    }
    pages.push({ url: finalUrl, title, status, shot: fs.existsSync(shot) ? shot : null,
                 text: scraped.text || "", headings: scraped.headings || [], controls: scraped.controls || [] });
    await page.close();
  }

  await browser.close();

  const apiList = [...api.values()].slice(0, 80);
  const objects = [];
  const seen = new Set();
  for (const a of apiList) { const o = objFromUrl(a.url); if (o && !seen.has(o.type + o.id)) { seen.add(o.type + o.id); objects.push(o); } }

  out({
    ok: true,
    entry: ENTRY,
    pages,
    api: apiList,
    objects: objects.slice(0, 15),
    forms: forms.slice(0, 20),
    links: [...links].filter((l) => !visited.has(l)).slice(0, 40),
    auth,
    consoleErrors,
  });
  process.exit(0);
})().catch((e) => { out({ ok: false, err: String(e && e.message || e) }); process.exit(0); });
