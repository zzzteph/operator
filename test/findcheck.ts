/**
 * test/findcheck — the pure verification judge. Run:
 *   OPERATOR_DB=/tmp/x/findcheck.db bun run test/findcheck.ts
 */
import { judge, replayable, hasStrongOracle, stripAuthHeaders, SAFE_METHODS } from "../src/findcheck.ts";

let pass = 0, fail = 0;
function ok(name: string, cond: boolean, extra?: string) {
  if (cond) { pass++; } else { fail++; console.error(`FAIL: ${name}${extra ? ` — ${extra}` : ""}`); }
}
const eq = (name: string, a: unknown, b: unknown) => ok(name, a === b, `got ${JSON.stringify(a)} want ${JSON.stringify(b)}`);

// --- hasStrongOracle ---
ok("strong: expect", hasStrongOracle({ expect: "49" }));
ok("strong: absent", hasStrongOracle({ absent: "Login" }));
ok("strong: status", hasStrongOracle({ status: 200 }));
ok("weak: empty spec", !hasStrongOracle({}));
ok("weak: blank expect", !hasStrongOracle({ expect: "   " }));

// --- replayable ---
ok("GET replayable", replayable("GET", {}).ok);
ok("HEAD replayable", replayable("HEAD", {}).ok);
ok("POST not replayable without oracle", !replayable("POST", {}).ok);
ok("POST replayable with marker", replayable("POST", { expect: "49" }).ok);
ok("DELETE needs oracle", !replayable("DELETE", {}).ok);
ok("lowercase get", replayable("get", {}).ok);

// --- stripAuthHeaders ---
{
  const raw = "GET /me HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer abc\r\nCookie: s=1\r\nX-Api-Key: k\r\nAccept: */*\r\n\r\n";
  const out = stripAuthHeaders(raw);
  ok("strips Authorization", !/Authorization:/i.test(out));
  ok("strips Cookie", !/Cookie:/i.test(out));
  ok("strips X-Api-Key", !/X-Api-Key:/i.test(out));
  ok("keeps Host", /Host: x/.test(out));
  ok("keeps Accept", /Accept:/.test(out));
}

// --- judge: marker present → verified ---
{
  const v = judge({ method: "POST", originalStatus: 200, spec: { expect: "49" }, replay: { status: 200, body: "result=49 ok" } });
  eq("marker present verdict", v.status, "verified");
  ok("marker detail mentions held", /held/.test(v.detail));
}
// --- judge: marker missing → refuted ---
{
  const v = judge({ method: "POST", originalStatus: 200, spec: { expect: "49" }, replay: { status: 200, body: "result=error" } });
  eq("marker missing verdict", v.status, "refuted");
  ok("replayed status carried", v.replayedStatus === 200);
}
// --- judge: absent holds / fails ---
eq("absent holds", judge({ method: "GET", originalStatus: 401, spec: { absent: "Please log in" }, replay: { status: 200, body: "secret data" } }).status, "verified");
eq("absent fails", judge({ method: "GET", originalStatus: 401, spec: { absent: "Please log in" }, replay: { status: 200, body: "Please log in first" } }).status, "refuted");
// --- judge: status oracle ---
eq("status match", judge({ method: "GET", originalStatus: 500, spec: { status: 200 }, replay: { status: 200, body: "" } }).status, "verified");
eq("status mismatch", judge({ method: "GET", originalStatus: 500, spec: { status: 200 }, replay: { status: 403, body: "" } }).status, "refuted");
// --- judge: combined oracles AND-semantics ---
eq("expect ok + status bad → refuted", judge({ method: "GET", originalStatus: 200, spec: { expect: "root:", status: 200 }, replay: { status: 500, body: "root:x:0:0" } }).status, "refuted");
// --- judge: no oracle, status echoes → unverified (not verified) ---
{
  const v = judge({ method: "GET", originalStatus: 200, spec: {}, replay: { status: 200, body: "whatever" } });
  eq("no-oracle status-echo verdict", v.status, "unverified");
  eq("no-oracle oracle label", v.oracle, "status-only");
}
// --- judge: could not replay → unverified with reason ---
{
  const v = judge({ method: "DELETE", originalStatus: 204, spec: {}, replay: null, reason: "DELETE is state-changing and no oracle was given" });
  eq("no-replay verdict", v.status, "unverified");
  ok("no-replay reason", /state-changing/.test(v.detail));
}
// --- judge: stripAuth note surfaces ---
ok("stripAuth note", /unauthenticated replay/.test(judge({ method: "GET", originalStatus: 401, spec: { expect: "admin", stripAuth: true }, replay: { status: 200, body: "admin panel" } }).detail));

console.log(`findcheck: ${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
