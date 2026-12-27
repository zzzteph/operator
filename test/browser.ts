// operator_browser_map runner: drive chromium over a local multi-page app and
// verify it captures the API calls, forms, IDOR object ids and screenshots that
// feed the app map. Skips cleanly when chromium/playwright isn't present. Run:
//   OPERATOR_DB=<scratch>/x.db bun run test/browser.ts
import { mkdtempSync, mkdirSync, writeFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) pass++; else { fail++; console.log("FAIL:", name); } };

const dir = mkdtempSync(join(tmpdir(), "bmtest-"));
const site = join(dir, "site"), shots = join(dir, "shots");
mkdirSync(site); mkdirSync(shots);
writeFileSync(join(site, "index.html"), `<html><head><title>Shop Home</title></head><body><h1>Home</h1>
<a href="/account.html">Account</a> <a href="/login.html">Login</a>
<script>fetch('/api/orders/1001').catch(()=>{});fetch('/api/products?q=x').catch(()=>{})</script></body></html>`);
writeFileSync(join(site, "account.html"), `<html><head><title>Account</title></head><body><h1>Account</h1>
<script>fetch('/api/users/42/profile').catch(()=>{});try{localStorage.setItem('jwt','x')}catch(e){}</script></body></html>`);
writeFileSync(join(site, "login.html"), `<html><head><title>Login</title></head><body>
<form action="/api/login" method="post"><input name="user" type="text"><input name="pass" type="password"></form></body></html>`);

const port = 8000 + Math.floor(Math.random() * 1500);
const srv = Bun.spawn(["python3", "-m", "http.server", String(port)], { cwd: site, stdout: "ignore", stderr: "ignore" });
await Bun.sleep(1000);

const runner = join(import.meta.dir, "..", "scripts", "browser-map.cjs");
const proc = Bun.spawn([process.execPath, runner, JSON.stringify({ url: `http://localhost:${port}/`, maxPages: 6, outDir: shots })], { stdout: "pipe", stderr: "pipe" });
const text = await new Response(proc.stdout).text();
await proc.exited;
srv.kill();

let res: any = {};
try { res = JSON.parse(text.trim() || "{}"); } catch { /* leave empty → fails below */ }

if (res.ok === false && /playwright not available|could not launch chromium/i.test(res.err || "")) {
  console.log("SKIP: no chromium/playwright in this environment —", res.err);
} else {
  const strip = (u: string) => (u || "").replace(/^https?:\/\/[^/]+/, "");
  const titles = (res.pages || []).map((p: any) => p.title);
  const apiPaths = (res.api || []).map((a: any) => strip(a.url));
  const objs = res.objects || [];
  ok("runner succeeded", res.ok === true);
  ok("crawled home + account + login", ["Shop Home", "Account", "Login"].every((t) => titles.includes(t)));
  ok("captured the orders XHR", apiPaths.some((u: string) => u.startsWith("/api/orders/1001")));
  ok("captured the users XHR", apiPaths.some((u: string) => u.startsWith("/api/users/42/profile")));
  ok("extracted IDOR objects (orders#1001, users#42)",
    objs.some((o: any) => o.type === "orders" && o.id === "1001") && objs.some((o: any) => o.type === "users" && o.id === "42"));
  ok("detected the login form", !!res.auth?.loginForm);
  ok("detected the stored token", !!res.auth?.tokenStored);
  ok("wrote screenshot files", (res.pages || []).filter((p: any) => p.shot).length >= 2 && readdirSync(shots).some((f) => f.endsWith(".png")));
  ok("stayed same-origin (no external pages)", (res.pages || []).every((p: any) => (p.url || "").includes(`localhost:${port}`)));
  ok("captured rendered page text (model can read the app)", (res.pages || []).some((p: any) => /home|account/i.test(p.text || "")));
  ok("captured section headings", (res.pages || []).some((p: any) => (p.headings || []).some((h: string) => /home|account/i.test(h))));
}

rmSync(dir, { recursive: true, force: true });
console.log(`${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
