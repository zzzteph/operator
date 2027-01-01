// The briefing must carry the pentest doctrine: breadth-then-focus, a measured
// impact on findings, and an adversarial self-check before recording one. Run:
//   OPERATOR_DB=<scratch>/x.db bun run test/briefing.ts
import { briefing, childBrief, TOOL_OUTPUT_LIMITS } from "../src/orchestrator";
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

// dig into application functionality + the auth-wall / credentials lever
ok("dig into what the app does", b.includes("Dig into what the application does"));
ok("names auth-gate mechanisms incl DigiD/SAML", b.includes("DigiD") && b.includes("SAML"));
ok("uses credentials from context to log in", b.includes("log in") && b.includes("real features"));

// application model: map the app; a login is one feature, never a gate
ok("tells the agent to explore web apps in a real browser", b.includes("operator_browser_map"));
ok("browser-first, always for a single-page app", /single-page app/i.test(b) && /JS shell/i.test(b));
ok("tells the agent to map the application", b.includes("operator_app_map"));
ok("maps features/objects/roles for IDOR/BOLA", /features/i.test(b) && /object/i.test(b) && b.includes("IDOR/BOLA"));
ok("go deep on a few apps, not sweep", /deep on one or two/i.test(b));
ok("crawls each live app with katana", /katana/i.test(b) && /crawl/i.test(b));
ok("content-brutes with ffuf + the paths wordlist", /ffuf/i.test(b) && /paths\.txt/.test(b));
ok("runs nuclei exposure templates per app", /nuclei/i.test(b) && /tags exposure/i.test(b));
ok("no one giant nuclei blast as coverage", /giant blast/i.test(b) && /per app or per cluster/i.test(b));
ok("the three scanners are mandatory initial exploration", /MANDATORY initial exploration/i.test(b) && /operator will NOT accept a clean/i.test(b));
ok("a login is just one feature, never a stop", /login is just ONE feature/i.test(b));
ok("missing credentials never ends exploration", /absence never ends exploration/i.test(b) || /never waits on credentials/i.test(b));
ok("keep testing everything the app exposes without a session", /keep testing everything the app exposes/i.test(b));
ok("'blocked' means attacked and couldn't get through (not a skip)", /could not get through/i.test(b) && /it is not a skip/i.test(b));
ok("the credentials guardrail is gone — no operator_need_credentials", !b.includes("operator_need_credentials"));

// keep tool output lean (context frugality)
ok("tells the agent to keep tool output small", b.includes("Keep tool output small") && /head\/grep\/jq/.test(b));
ok("tool-output cap is tightened below the engine default", TOOL_OUTPUT_LIMITS.max_lines <= 2000 && TOOL_OUTPUT_LIMITS.max_bytes <= 50 * 1024);
ok("tool-output cap is never zero/absurd", TOOL_OUTPUT_LIMITS.max_lines >= 20 && TOOL_OUTPUT_LIMITS.max_bytes >= 2048);

// web search is off; subagents get a cluster of applications
ok("tells the agent there is no web search", b.includes("no web-search tool"));
ok("subagent gets a cluster of applications", b.includes("a cluster of related applications"));

// intent-graph planner: the frontier drives "what next", and multi-target work fans out per host
ok("points the agent at the frontier (operator_next)", b.includes("operator_next"));
ok("explains the frontier as ranked concrete intents", /ranked frontier|ranked list of concrete intents/.test(b));
ok("one agent per host, fan out on multiple targets", b.includes("ONE AGENT PER HOST") && b.includes("one worker per target"));
const child = childBrief(scope);
ok("worker is told to pull its slice's frontier", child.includes("operator_next"));

// spec→map ingestion: the fact-grained surface (0.5.2)
ok("tells the agent to ingest API specs", b.includes("operator_ingest_spec"));
ok("names where specs live (OpenAPI/Swagger/GraphQL)", /OpenAPI|Swagger/.test(b) && b.includes("GraphQL"));
ok("explains concrete intents persist until closed", b.includes("stays open until you close it") || b.includes("concrete intent on a"));

// --- wildcard scope: discovery → applications → cluster/batch, ports welcome ---
const wild = briefing({ goal_text: "g", title: "t" } as any, [{ kind: "wildcard", value: "*.example.com" }]);
ok("port scanning is welcome", wild.includes("port-scan") && wild.includes("sit on any port"));
ok("think in applications, not hosts", wild.includes("think in applications, not hosts"));
ok("cluster the apps and batch them", wild.includes("work a whole cluster as a batch"));
ok('"cover" means tested, not listed', wild.includes("actually tested to confirmed or refuted"));

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
