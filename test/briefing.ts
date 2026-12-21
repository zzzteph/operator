// The briefing must carry the pentest doctrine ported from artex: breadth-then-focus, a measured
// impact on findings, and an adversarial self-check before recording one. Run:
//   OPERATOR_DB=<scratch>/x.db bun run test/briefing.ts
import { briefing } from "../src/orchestrator";
import type { ScopeEntry } from "../src/scope";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) { pass++; } else { fail++; console.log("FAIL:", name); } };

const scope: ScopeEntry[] = [{ kind: "host", value: "app.example.com" }];
const b = briefing({ goal_text: "Find and chain vulnerabilities", title: "t" } as any, scope);

ok("states the goal", b.includes("Find and chain vulnerabilities"));

// #3 breadth-then-focus
ok("breadth: keep several routes going", /keep two or\s*three routes/.test(b));
ok("focus only on evidence of reaching the goal", b.includes("Concentrate on a route only once it shows real signs"));
ok("a setback is not a dead end", b.includes('"tried once" is not') && b.includes('"exhausted"'));
ok("no unmotivated retries", b.includes("Don't retry a blocked route just to retry it"));

// #2 measured impact
ok("finding carries a measured impact with a denominator", b.includes("measured impact") && b.includes("denominator"));

// #1 adversarial gate
ok("try to break your own claim first", b.includes("turn on yourself and try to break the claim"));
ok("PoC must show the goal reached end to end", b.includes("actually reached, end to end"));
ok("five-point opposite case", b.includes("Argue the") && b.includes("simpler,"));
ok("CVE/version match is not a finding", b.includes("matches a CVE") || b.includes("matching version"));
ok("zero findings is valid", b.includes("Recording zero") && b.includes("valid, honest outcome"));

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
