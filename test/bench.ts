// Benchmark scorer: the pure score() core (coverage, misses, unmatched findings,
// recall math, claim-field isolation), plus structural guards on the committed
// boxcutter manifest and a few golden signature anchors. No live run needed. Run:
//   OPERATOR_DB=<scratch>/x.db bun run test/bench.ts
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { score, claimText, CLAIM_FIELDS, type Manifest } from "../bench/score.ts";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) pass++; else { fail++; console.log("FAIL:", name); } };

// ---- pure score() on a tiny synthetic manifest ----
const mf: Manifest = {
  target: "t", source: "s", planted_count: 4,
  planted: [
    { id: "a", where: "/a", diff: "E", sig: ["/api/a", "bug a"] },
    { id: "b", where: "/b", diff: "M", sig: ["/api/b"] },
    { id: "c", where: "/c", diff: "H", sig: ["technique c"] },
    { id: "d", where: "/d", diff: "", sig: ["/api/d"] },
  ],
};

{
  const findings = [
    { detail: "Found a bug at /api/a and also /api/b in one finding" }, // covers a + b
    { detail: "A write-up mentioning technique c here" },               // covers c
    { detail: "Totally unrelated prose about nothing planted" },        // matches nothing
  ];
  const r = score(findings, mf);
  ok("covers a+b+c", r.covered.map((x) => x.id).sort().join() === "a,b,c");
  ok("misses d", r.missed.map((x) => x.id).join() === "d");
  ok("recall 3/4 = 75%", r.recall === 75);
  ok("one finding covers two bugs", JSON.stringify(r.coveredBy.get("a")) === "[0]" && JSON.stringify(r.coveredBy.get("b")) === "[0]");
  ok("unmatched finding index is the prose one", JSON.stringify(r.unmatched) === "[2]");
  const md = r.byDiff(r.missed);
  ok("missed-by-diff counts the unrated miss", md[""] === 1 && md.E === 0 && md.H === 0);
}

// matching is case-insensitive on the finding side
ok("case-insensitive finding text", score([{ detail: "BUG A!!" }], mf).covered.some((b) => b.id === "a"));

// empty findings → 0% recall, nothing crashes
ok("no findings → 0% recall", score([], mf).recall === 0);

// claimText reads only CLAIM_FIELDS — request/response (raw HTTP) must not credit a bug
ok("claimText ignores response body", claimText({ response: "/api/a leaked here" } as any) === "\n\n\n\n\n");
ok("claimText reads the claim fields in order", claimText({ detail: "X", impact: "Y", reproduce: "Z" } as any) === "\nx\ny\nz\n\n");
{
  // a bug named only in the response field is NOT covered (no coverage theater)
  const r = score([{ response: "hit /api/a" }], mf);
  ok("response-only mention does not cover the bug", !r.covered.some((b) => b.id === "a") && r.unmatched.length === 1);
}

// ---- structural guards on the committed boxcutter manifest ----
const real: Manifest = JSON.parse(readFileSync(resolve(import.meta.dir, "../bench/boxcutter.json"), "utf8"));
ok("boxcutter has 108 planted bugs", real.planted.length === 108);
ok("planted_count matches array", real.planted_count === real.planted.length);
ok("no duplicate ids", new Set(real.planted.map((b) => b.id)).size === real.planted.length);
ok("every bug has a where + a non-empty sig list", real.planted.every((b) => !!b.where && Array.isArray(b.sig) && b.sig.length > 0));
ok("every sig entry is a non-empty string", real.planted.every((b) => b.sig.every((s) => typeof s === "string" && s.length > 0)));
ok("every sig is lowercase (else it can never match lowercased finding text)", real.planted.every((b) => b.sig.every((s) => s === s.toLowerCase())));
ok("diff is one of E/M/H/empty", real.planted.every((b) => ["E", "M", "H", ""].includes(b.diff)));

// ---- golden signature anchors: hand-written findings must hit the intended id ----
const hits = (detail: string) => score([{ detail }], real).covered.map((b) => b.id);
ok("cmd-injection anchor", hits("OS command injection in GET /api/tools/dns?host=x;id").includes("cmd-injection"));
ok("ssrf anchor", hits("Unauthenticated SSRF in /api/internal/fetch?url=, file:///etc/passwd").includes("ssrf"));
ok("deserialization anchor", hits("pickle deserialization in /api/preferences via the prefs cookie").includes("deserialization"));
ok("graphql-secret-field anchor", hits("GraphQL systemInfo leaks jwtSecret and flag").includes("graphql-secret-field"));
ok("bare 'csrf' no longer steals the account/email csrf bug", !hits("GraphQL queries accept GET (CSRF)").includes("csrf"));
ok("GET (csrf) phrase credits graphql-csrf instead", hits("GraphQL queries accept GET (CSRF)").includes("graphql-csrf"));
ok("prose matching no planted bug covers nothing", hits("The storefront has a nice carbon-neutral shipping banner").length === 0);

console.log(`${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
