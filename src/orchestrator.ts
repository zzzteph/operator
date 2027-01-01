/**
 * orchestrator — drives one opencode session per operator session. It writes the
 * per-session opencode config (an OpenAI-compatible provider, so Chinese
 * endpoints like DeepSeek/Qwen/GLM/Kimi work by base URL + model id), connects
 * the recorder MCP, seeds the briefing, then streams opencode's events into the
 * store: cost, tool calls, findings-via-recorder, done/failed. Spend is recorded
 * and shown live; the UI's Stop (AbortController) is how a run ends early.
 *
 * The agent decides everything about the pentest. We only brief it, bound it,
 * and record what it reports. Needs a configured model/provider to run; without
 * one, start() throws and the server reports that cleanly.
 */
import * as OpenCodeSDK from "@opencode/sdk";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import * as store from "./store.ts";
import * as log from "./log.ts";
import { verifyProvider } from "./verify.ts";
import { SCOPE_RULES, scopeKindLabel, type ScopeEntry } from "./scope.ts";
import * as plan from "./plan.ts";
import { formatFrontier } from "./frontier.ts";
import { sendHttp } from "./http-evidence.ts";
import { exploreTargetHosts } from "./explore-run.ts";

interface Running { host: any; abort: AbortController; watchdog?: ReturnType<typeof setInterval>; dispose?: () => void; }
const running = new Map<string, Running>();

const RECORDER = new URL("./recorder-mcp.ts", import.meta.url).pathname;
const DATA = new URL("../data/", import.meta.url).pathname;

// The per-tool-result output cap lives in store.ts (shared with the server + persisted per session).
// Re-exported here because the briefing/config tests and callers reach for it through orchestrator.
export { TOOL_OUTPUT_LIMITS } from "./store.ts";

// When the scope is a wildcard or an IP range, there is no concrete host to start on:
// finding the live targets is itself part of the job, and each one must then be tested as
// deeply as a host handed over by name — not left at the DNS/recon level. (With only exact
// hosts or URLs this is empty, so that path is unchanged.)
export function discoveryGuidance(scope: ScopeEntry[]): string[] {
  const wild = scope.some((e) => e.kind === "wildcard");
  const cidr = scope.some((e) => e.kind === "cidr");
  if (!wild && !cidr) return [];
  const find = [
    wild && "for a *.domain, enumerate its subdomains (subfinder, and the wordlist through dnsx), then resolve and probe them (dnsx, httpx) to see which are live web apps",
    cidr && "for an IP range, sweep it (nmap, httpx) for live hosts and services",
  ].filter(Boolean).join("; ");
  const covers = wild && cidr ? "every subdomain of the wildcard and the IP range" : wild ? "every subdomain of the wildcard" : "the IP range";
  return [
    ``,
    `This scope names no host to start on — it covers ${covers}, so discovering the live targets is part of the job. First ${find}; port-scan and fingerprint services where it helps (nmap, httpx) — an application can sit on any port, not just 80/443. Mine the Wayback Machine (above) for each domain too. Record what you find with operator_asset_record.`,
    `Recon maps the surface; it is not the deliverable. Once you know what is live, think in applications, not hosts: fold the hosts, ports and services into the actual applications behind them — a login portal, an API, an admin console, a citizen-services app, a payment flow, a device's management service — and test those. The only output that counts is confirmed findings with evidence; a list of hosts, ports or endpoints is worth nothing on its own.`,
    `Group the applications into clusters that share a stack, vendor or platform (every TYPO3 site, every Signalen instance, one vendor's payment apps, a family of ASP.NET portals) and work a whole cluster as a batch: fingerprint and map one member, build the test or exploit once, then replay it across every app in the cluster and note where each differs. This is where subagents earn their keep — hand each subagent one cluster, not a random pile of hosts, so a working technique sweeps the group instead of being rediscovered app by app.`,
    `Don't blast one giant nuclei sweep across hundreds of hosts and call it coverage — that is what produces a thousand tool calls and no findings. Cover every application the scope reaches, but "cover" means actually tested to confirmed or refuted, never just listed.`,
  ];
}

// The CLI toolbox the image ships (see Dockerfile). The agent runs these through its shell, so —
// unlike the operator_* MCP tools, which it sees as real tool schemas — it only knows they exist
// because the briefing names them. start() verifies each is actually on PATH (Bun.which) before the
// briefing lists it, so the briefing never promises a tool this run doesn't have.
const TOOLBOX: { bins: string[]; label: string; why: string }[] = [
  { bins: ["subfinder"], label: "subfinder", why: "passive subdomain enumeration" },
  { bins: ["dnsx"], label: "dnsx", why: "resolve hosts and brute-force subdomains with a wordlist" },
  { bins: ["httpx"], label: "httpx", why: "probe hosts for live web apps — status, titles, tech fingerprint" },
  { bins: ["katana"], label: "katana", why: "crawl each live app for its endpoints, URLs and parameters (feed route_discovery)" },
  { bins: ["ffuf"], label: "ffuf", why: "content / directory brute-force with the seeded paths wordlist — the dirb-style step" },
  { bins: ["nuclei"], label: "nuclei", why: "exposure & misconfig templates per app (-tags exposure,config,backup,files,panel) — not one giant blast" },
  { bins: ["nmap"], label: "nmap", why: "port and service scanning — apps live on any port, not just 80/443" },
  { bins: ["sqlmap"], label: "sqlmap", why: "SQL-injection testing" },
  { bins: ["trufflehog"], label: "trufflehog", why: "find secrets in repos, files and responses" },
  { bins: ["chromium", "chromium-browser"], label: "chromium", why: "headless browser for JS-heavy apps and screenshots" },
  { bins: ["curl", "wget"], label: "curl / wget", why: "raw HTTP, Wayback CDX queries, scripting" },
  { bins: ["dig", "host", "nslookup"], label: "dig", why: "DNS lookups" },
  { bins: ["python3", "python"], label: "python3", why: "write and run your own tooling" },
  { bins: ["git"], label: "git", why: "clone and read source" },
];
export interface ToolInventory { present: { label: string; why: string }[]; missing: string[]; }
/** Probe PATH for each toolbox entry so the briefing reflects what this run actually has. */
export function detectTools(): ToolInventory {
  const present: { label: string; why: string }[] = [], missing: string[] = [];
  for (const t of TOOLBOX) {
    let found = false;
    for (const b of t.bins) { try { if ((globalThis as any).Bun?.which?.(b)) { found = true; break; } } catch { /* ignore */ } }
    if (found) present.push({ label: t.label, why: t.why }); else missing.push(t.label);
  }
  return { present, missing };
}

export function briefing(s: store.SessionRow, scope: ScopeEntry[], mcpNames: string[] = [], context = "", tools?: ToolInventory): string {
  const lines = scope.map((e) => `  - ${e.value} (${scopeKindLabel(e.kind)})`).join("\n");
  // When start() hasn't probed PATH (e.g. unit tests), assume the shipped toolbox is all present.
  const inv: ToolInventory = tools ?? { present: TOOLBOX.map((t) => ({ label: t.label, why: t.why })), missing: [] };
  const mcpHint = mcpNames.length
    ? `\nExtra MCP tool servers are attached to this run for you to use: ${mcpNames.join(", ")}.\n`
    : "";
  const ctx = context.trim()
    ? `\nCONTEXT you have been given (credentials, test cards, logins, notes) — use these to reach deeper:\n${context.trim()}\n`
    : "";
  return [
    `You are an authorized penetration tester. This engagement is fully authorized by the asset owner.`,
    `Goal: ${s.goal_text}`,
    ctx,
    ``,
    `STRICT SCOPE — touch nothing outside this list:`,
    lines || "  (none — nothing is in scope: write a note saying so and finish)",
    SCOPE_RULES,
    `A host you discover (DNS, certificates, links, enumeration) is in scope only if an entry here covers it`,
    `— but a *.domain entry does cover its subdomains, so those are yours to test, not just to list.`,
    `The operator can change the scope while you work. Call operator_scope_get before you touch a host`,
    `you have not touched yet, and follow what it returns.`,
    ``,
    `YOUR TOOLBOX — you work from a normal shell, and these are installed and on your PATH right now. Run them`,
    `directly (e.g. \`httpx -l hosts.txt -title -tech-detect\`); this is what you have, so use it:`,
    ...inv.present.map((t) => `  • ${t.label} — ${t.why}`),
    ...(inv.missing.length ? [`Not installed in this run, so don't rely on them: ${inv.missing.join(", ")}.`] : []),
    `Write your own tooling (python3, curl, the shell) whenever it helps. There is no web-search tool in this run —`,
    `rely on these tools, your own scripts, and what you already know; don't try to search the web. Seeded inputs:`,
    `a subdomain wordlist at ${join(DATA, "subdomains.txt")}, a content/paths wordlist at ${join(DATA, "paths.txt")}`,
    `(point ffuf at it: \`ffuf -w ${join(DATA, "paths.txt")} -u URL/FUZZ\`), and a payload set at ${join(DATA, "payloads.json")}.`,
    `Mine historical URLs from the Wayback Machine for each in-scope domain — it surfaces old endpoints, parameters,`,
    `API paths and forgotten subdomains that live probing misses: \`curl -s "https://web.archive.org/cdx/search/cdx?url=*.DOMAIN/*&output=text&fl=original&collapse=urlkey"\`.`,
    `web.archive.org is not your target, so query it with your own curl, not operator_http_request; keep only what is`,
    `in scope and live, and skip it if web.archive.org is unreachable from this network.`,
    ...discoveryGuidance(scope),
    mcpHint,
    ``,
    `How to go about it: map the attack surface first — the different kinds of entry a target has — and keep two or`,
    `three routes of different mechanisms going at once (say an upload chain and an auth bypass) rather than falling for`,
    `the first elegant-looking one. Concentrate on a route only once it shows real signs of reaching the goal. A first`,
    `setback is not a dead end: a filtered payload, a 404, an injection that doesn't echo — change the encoding, method,`,
    `parameter or path and exhaust the reasonable tries for that route before you drop it ("tried once" is not`,
    `"exhausted"). Once a route is genuinely blocked, leave it; reopen it only when something new turns up — a new entry`,
    `point, parameter or finding — and you can say what is different this time. Don't retry a blocked route just to retry it.`,
    ``,
    `Record your work as you go with the operator_* tools — this is required, it is how your work is tracked:`,
    `  • operator_hypothesis_create before you start testing an idea; operator_hypothesis_update as you learn`,
    `    (testing → confirmed/refuted), with evidence and a confidence score (0-100).`,
    `  • operator_http_request to send the request that proves something. operator sends it itself (in scope`,
    `    only) and keeps the exact request and response as evidence. Explore with your own tools as you like,`,
    `    then replay the proving request through operator_http_request.`,
    `  • operator_browser_map to open a web app in a real browser and see what curl cannot — the API calls its JS`,
    `    actually fires, its forms, routes and object ids, with a screenshot of each page. Use it before you test any`,
    `    web app, and ALWAYS for a single-page app, so you test the real surface and not an empty shell.`,
    `  • operator_probe_paths to content-discover a target's UNLINKED surface: a built-in list of admin areas, API`,
    `    specs/docs, source-control and backup artifacts, config/secret files and common endpoints. Run it early on`,
    `    every target (and on any new host) — it turns up pages and specs that are neither linked nor in the UI, and`,
    `    its hits feed straight into operator_ingest_spec and your frontier.`,
    `  • operator_asset_record to put what recon finds into the asset graph — in-scope hosts (kind "host"), endpoints`,
    `    and urls — in bulk. This is how discovery becomes tracked, browsable, testable surface instead of a scratch`,
    `    file; record every live and resolved host, not just the ones you test first.`,
    `  • operator_check_takeover to test hosts for subdomain takeover / dangling DNS — it fetches each and matches the`,
    `    response against cloud-provider "unclaimed resource" fingerprints (S3, GitHub Pages, Heroku, Fastly, Azure,`,
    `    Netlify, Vercel, Shopify, Zendesk…). Run it over resolved-but-not-live and dangling-CNAME hosts; a hit is a`,
    `    subdomain finding to confirm and record.`,
    `  • operator_sweep to EXPLORE a whole cluster: it runs one check across every host you pass, records each host's`,
    `    live/status/title/tech, attaches the live ones to the target, and flags matches. This is how you touch hundreds`,
    `    of live hosts cheaply instead of testing one and asserting the rest — run check "probe" to triage a cluster, then`,
    `    "path"/"contains" for the stack's known endpoints; then deep-dive the interesting hits. The run will not finish`,
    `    while you have touched only a fraction of the live hosts recon found.`,
    `  • operator_explore_hosts to BROWSER-explore a whole cluster without hand-opening each host: operator itself drives a`,
    `    headless-Chromium visit across every live host of a target — a screenshot + probe of each (so no host is invisible)`,
    `    and a deep crawl once per DISTINCT app, feeding every endpoint/object it finds into your frontier. It is bounded and`,
    `    resumable (skips hosts already explored), so call it again on the same target to continue. Run it on every cluster in`,
    `    recon: HTTP-probing a host is not seeing it, and the run will not finish while a cluster's live hosts have never been`,
    `    opened in a browser. This is how "2,000 live hosts" becomes 2,000 seen apps instead of the 20 you'd open by hand.`,
    `  • operator_battery to give every host the SAME DEPTH as a solo target. Sweep proves you reached the hosts; battery`,
    `    proves you actually RAN the cluster's checklist against each one. Map/confirm a check on a representative, then`,
    `    battery it across the whole cluster tagged with its class — route_discovery, injection (payload + the marker that`,
    `    proves it fired), misconfig (an exposed file/debug path), known_cve (a version/CVE tell). It records a per-host`,
    `    (host,class) coverage cell and flags any host that answers differently. The run will not finish while a cluster's`,
    `    mechanical classes are un-run on some of its hosts: the unpatched version, the dev host with debug on, the one`,
    `    extra exposed file hide on the host you skipped. Deep classes (auth, access control, SSRF, business logic) stay on`,
    `    a representative plus any flagged host — identical hosts inherit.`,
    `  • operator_target_hosts to attach a cluster's known hosts to its target when you didn't pass them at creation —`,
    `    the membership the plan, the report and the breadth/depth gates measure (operator_sweep attaches live hosts for you).`,
    `  • operator_finding_record for anything you confirm, linked to its hypothesis, citing those exchange ids, with`,
    `    numbered steps to reproduce and a measured impact — the attacker's result as a number with its denominator`,
    `    ("3 of 20 payloads returned another tenant's rows; 17 rejected", "commands run: 2, output returned: yes") and`,
    `    what the defence stopped; if no number is possible, say what you tried and why it can't be measured. A finding`,
    `    without real evidence is refused; for something that isn't HTTP, give the exact command and its output instead.`,
    `    ALWAYS pass \`verify\` with an oracle: operator replays the proving request and marks the finding VERIFIED only`,
    `    when the oracle holds on that fresh request. Put a marker in verify.expect that proves the bug — an SSTI result`,
    `    like 49, a leaked secret, a file's contents, a value from another user's record — or use verify.absent (a string`,
    `    that must be gone, like a login prompt) / verify.status; set verify.strip_auth to prove it works with no`,
    `    credentials. A bare status echo is NOT verification. Verified findings are the ones people trust — verify every one.`,
    `  • operator_verify_finding to verify a finding you already recorded (same oracle: expect/absent/status, strip_auth) —`,
    `    for when you record first and prove after, or when the finish check reports findings still unverified.`,
    `  • operator_chain_record when several findings combine into a bigger impact — build a chain from VERIFIED findings.`,
    `  • operator_asset_record (batched) for endpoints/hosts/urls you discover.`,
    `  • operator_screenshot_attach for browser evidence (drive chromium yourself; save a PNG, attach its path).`,
    `  • operator_scope_get to read the current scope (it can change mid-run).`,
    `  • operator_skill to load a prescriptive attack playbook for a stack/technique. SKILLS matter: do NOT improvise`,
    `    deep technique from scratch — when a target matches a skill (operator_target_add and the plan board name it, or`,
    `    run operator_skill with no argument to see them all), load it and follow it step by step, through its ESCALATE &`,
    `    RECORD step. The checklist is WHAT to cover; a skill is HOW to attack it. A finding is step 1, not the end: when a`,
    `    skill says to turn a leak into real access (use the key, enumerate the mutation, exploit the version), do it and`,
    `    record the access with measured impact. Don't mark a matched target's classes clean until you've worked its skill.`,
    `  • operator_next for WHAT TO TEST NEXT — your frontier: a ranked list of concrete intents ("IDOR on orders#1001",`,
    `    "SSRF via the avatar-import feature", "work the login/SSO surface"), derived from the apps and objects you have`,
    `    mapped. Call it whenever you are deciding what to do next and work the top item to a result — this is how you go`,
    `    deep instead of re-scanning the surface. operator_intent records a new lead you spot (so it is not lost) or closes`,
    `    one you finished. Recording coverage on a class clears that class's GENERIC intent — but a concrete intent on a`,
    `    specific endpoint or object stays open until you close it (operator_intent close) or a finding lands on it, so the`,
    `    run keeps pushing you to work each one.`,
    `  • operator_ingest_spec turns an OpenAPI/Swagger JSON or a GraphQL __schema introspection result into one tracked`,
    `    intent PER ENDPOINT. The moment you find a spec (/api/docs, /openapi.json, /swagger.json, /v2/api-docs, or a GraphQL`,
    `    endpoint you can introspect), ingest it — a spec names endpoints and parameters that are NOT linked from the UI, and`,
    `    this is how you test every operation instead of the handful you'd reach by hand.`,
    `  • operator_ingest_crawl turns the raw OUTPUT of a crawl/content-brute (katana, ffuf, gau, waybackurls, hakrawler…) into`,
    `    one tracked intent PER ENDPOINT. This is the point of running those tools: pipe their URL list here and every path`,
    `    becomes a concrete lead in operator_next (id segments collapse to {id}, query params become inputs). A katana/ffuf run`,
    `    you don't ingest is wasted — the URLs die in your scratch buffer instead of becoming breadth you must work.`,
    ``,
    `HOW THIS RUN IS STRUCTURED — operator keeps a coverage board so you never lose the thread on a large scope.`,
    `Work in three phases, and call operator_plan_get whenever you are deciding what to do next: it is your to-do`,
    `list and your external memory, so pull it rather than trying to hold the whole picture in your head.`,
    `  1. RECON. Enumerate the surface (the discovery steps above) — run operator_probe_paths on each live app to`,
    `     catch unlinked admin pages, API specs and source/backup artifacts. Then go ACTIVE on every live app, don't stop`,
    `     at a handful of probed paths: CRAWL it with katana (\`katana -u URL -jc -kf all -d 3\`) to harvest its real`,
    `     endpoints and parameters; CONTENT-BRUTE it with ffuf and the seeded paths wordlist`,
    `     (\`ffuf -w ${join(DATA, "paths.txt")} -u URL/FUZZ -mc 200,204,301,302,307,401,403\`) to surface unlinked routes;`,
    `     and run nuclei's EXPOSURE templates against it (\`nuclei -u URL -tags exposure,config,backup,files,panel\`) to`,
    `     catch exposed .git/.env/configs/backups/admin panels and known-CVE misconfig. Feed the endpoints to`,
    `     route_discovery and the exposures to misconfig/known_cve, recording each hit as a lead or finding. Run nuclei`,
    `     per app or per cluster and READ the hits — never fire one giant blast across hundreds of hosts and call it coverage.`,
    `     These three are MANDATORY initial exploration, not optional extras: operator will NOT accept a clean`,
    `     route_discovery cell without a katana crawl or an ffuf content-brute named in the evidence, nor a clean misconfig`,
    `     cell without a nuclei exposure scan — operator_probe_paths alone is not enough. Run katana, ffuf and nuclei on`,
    `     every live app up front, before you move on, and PIPE the katana/ffuf URL list into operator_ingest_crawl so every`,
    `     path it found becomes a tracked lead in operator_next — an unrecorded crawl is wasted.`,
    `     Record each recon check on target "recon" with operator_coverage_record: ${plan.RECON_KEYS.join(", ")}. A clean discovery result (subdomains,`,
    `     route_discovery, wayback, js_secrets…) must say what you enumerated and how many — e.g. "ffuf: 5000 paths,`,
    `     3 found" — not a bare "nothing found". RECORD WHAT YOU FIND: every live and resolved in-scope host goes into`,
    `     operator_asset_record (kind "host", in bulk — one call takes the whole list). A host left in a scratch file is`,
    `     invisible — not in the report, not testable, lost. The run will not finish while recon claims far more hosts`,
    `     than you recorded. Then run the takeover class: check resolved-but-not-live hosts and dangling CNAMEs with`,
    `     operator_check_takeover — a host still pointed at a deleted S3 bucket / GitHub Pages / Heroku app is a`,
    `     subdomain takeover, and that is a finding. Then group the live apps into targets with operator_target_add —`,
    `     one per application or per cluster of identical apps, NOT one per raw host (a whole range of the same product`,
    `     is one target) — but clustering is for TESTING, not a reason to discard hosts: record them all first, and attach`,
    `     each cluster's hosts to its target (operator_target_add hosts, or operator_target_hosts). Do this`,
    `     across EVERY domain in scope, not just the first few: the run will not finish while an in-scope domain has no`,
    `     target, so enumerate each and register its live apps (or add one target noting a domain has no reachable app).`,
    `     Then SWEEP every cluster with operator_sweep — one call probes all its hosts, records each host's status/title/tech`,
    `     and attaches the live ones. A cluster of 200 hosts is explored by touching the 200, not by testing one and`,
    `     asserting the rest: the run will not finish while you have sent a request to only a fraction of the live hosts`,
    `     recon found. Breadth across the live hosts IS the work on a scope this size; then every host is owed real depth (step 2).`,
    `     Then BROWSER-explore every cluster with operator_explore_hosts: operator opens each live host in a headless browser`,
    `     itself — a screenshot + the rendered DOM/XHR of each, and a deep crawl once per distinct app — so you SEE hundreds`,
    `     of hosts instead of hand-opening a handful. A probe is not a look; the run will not finish while a cluster's live`,
    `     hosts have never been opened in a browser. It is bounded and resumable — call it again on the target to continue.`,
    `     operator ALSO runs this breadth itself in the background (binding any orphan live hosts to a cluster first), so it`,
    `     progresses even between your turns — but drive it yourself too; don't wait for it.`,
    `     Recon is complete only when it is DEMONSTRABLY complete, and operator checks that deterministically, not on your`,
    `     word: every declared IP RANGE (CIDR) is finite, so it must actually be scanned — enumerate every IP (resolve +`,
    `     port/liveness), record the live ones, and note the scan on "recon" citing the range and counts ("10.0.0.0/24:`,
    `     256 scanned, 12 up"); and every LIVE host — one you proved reachable — must belong to some target, because a`,
    `     reachable host in no application is one you found and will never test. The run will not finish while a declared`,
    `     range is unscanned or a live host is unassigned.`,
    `  2. TESTING. Work the targets one at a time. FIRST open each web app in a real browser with operator_browser_map`,
    `     — ALWAYS for a single-page app: curl sees only the empty JS shell, while the browser renders it, runs its JS`,
    `     and hands back the API calls it actually fires, its forms, in-app routes and object ids, with a screenshot of`,
    `     each page. Then map what the application DOES with operator_app_map — its features and workflows, its roles,`,
    `     and the object types with real sample ids to pivot on for`,
    `     IDOR/BOLA (deal ids, user ids, report ids). You are testing an application, not a host: without this map`,
    `     the access-control and business-logic checks are hollow. If the app exposes an API spec (OpenAPI/Swagger JSON) or`,
    `     a GraphQL endpoint, ingest it with operator_ingest_spec so every endpoint becomes a tracked lead. Then pull operator_next: it turns that map into a`,
    `     ranked frontier of concrete things to test (IDOR on a named object, injection in a named feature, the`,
    `     login/SSO surface) — work the top items to a result instead of re-scanning. Then cover every class and record it with`,
    `     operator_coverage_record: ${plan.APP_KEYS.join(", ")}. Mark each clean (tested WITH the access it needs`,
    `     — cite the operator_http_request exchange id or the exact command), found (and record the finding),`,
    `     blocked, or na (does not apply — say why). 'blocked' means you actually attacked the class and genuinely`,
    `     could not get through from here (a WAF, a role you lack, a login with no way past) — put what you tried in`,
    `     evidence; it is not a skip. A login is just ONE feature: if there is no way in, mark that one class blocked`,
    `     and keep testing everything else the app exposes — its public API, objects, uploads, workflows, static`,
    `     files, known CVEs. Never stop on a login and never fixate on it; the bugs are just as often in the`,
    `     functionality around it. A class left blank counts as untested.`,
    `     PER-HOST DEPTH — the rule that makes a thousand-host range as real as one box: a host discovered in a range`,
    `     is owed the SAME examination as one you'd submit on its own. Clustering decides WHAT to check, never WHICH`,
    `     hosts to check — there is no such thing as a host you mapped but didn't test. Once you have confirmed a`,
    `     cluster's checks on a representative, run them across EVERY member host with operator_battery — route_discovery,`,
    `     injection, misconfig, known_cve — one call per class hits the whole cluster, records a per-host (host,class)`,
    `     cell and flags any host that answers differently. The run will not finish while a cluster's mechanical classes`,
    `     are un-run on some of its hosts. Deep-dive each flagged host on its own; the deep classes (auth, access control,`,
    `     SSRF, business logic) you work on the representative and on the flagged hosts, and identical hosts inherit.`,
    `     Never test one host of a cluster and assert the other forty-five — that is the exact gap this closes.`,
    `  3. CORRELATION. Once every target is covered, look across them — shared stacks, one SSO/IdP, reused`,
    `     credentials, dev↔prod pairs — and chain what combines into more impact with operator_chain_record. Use the`,
    `     per-host ledger the battery built: a class that fired on several hosts of a cluster is ONE bug across them —`,
    `     record a single finding naming every affected host, not one per host; a leak on a non-production host is`,
    `     ammunition against its prod siblings (replay secrets, tokens, shared credentials); and the host that answered`,
    `     differently from its cluster is itself a lead — its difference (a weaker build, debug left on, an extra app)`,
    `     is often the pivot the identical hosts don't give you. operator surfaces these as named leads; chain them.`,
    `Registering a target is the START of work on it, not the finish. A big scope tempts you to register many apps,`,
    `poke each one's front door with a curl or two, and move on — that finds only the perimeter (version banners,`,
    `introspection, health pages), never the application bugs. operator holds you to a floor per app: you must actually`,
    `interact with it — open it in a browser or send real requests against its real features — before its checklist`,
    `counts. An app you only read from the outside is untested, however many classes you tick. Go deep on the apps you`,
    `have before you reach for more.`,
    `This checklist is a floor, not a script: the minimum you must examine and prove you examined, never the limit`,
    `of what to try — keep driving your own strongest leads in parallel. The run will not end while a target has`,
    `uncovered classes, so when one genuinely does not apply, mark it na with a reason instead of leaving it blank.`,
    ``,
    `Some targets are more than one service. When an app sits behind an edge/proxy, or fetches a URL for you (import`,
    `by URL, a webhook, an avatar/logo fetch, a PDF/preview renderer), treat it as two tiers: test the raw request`,
    `itself with operator_http_request \`raw\` for header/path smuggling, and use the fetch primitive as a way to reach`,
    `internal-only services (127.0.0.1, link-local, the origin behind the proxy, metadata endpoints). When you reach`,
    `an internal service that way, register it as its own target with operator_target_add and probe it — its data and`,
    `endpoints are in scope through the SSRF even though you can't hit them directly.`,
    ``,
    `Before you record a finding, turn on yourself and try to break the claim. The proof has to show the attacker's`,
    `goal actually reached, end to end — data really returned, a command really run with its output, another user's`,
    `resource really read or changed — not that a vulnerable-looking pattern or a matching version is present. Argue the`,
    `opposite case on five points: can a real attacker reach it; does it need an unrealistic starting position; does`,
    `something between the trigger and the impact block it; is the affected asset actually in scope; is there a simpler,`,
    `innocent explanation. "A version matches a CVE" or "the parameter looks injectable" is a hypothesis, not a finding,`,
    `until you trigger it. If a downstream control stops the goal, record a hardening note, not a finding. Recording zero`,
    `findings is a valid, honest outcome — never lower this bar to have something to show.`,
    ``,
    `Before each tool call, write one short sentence on what you are about to do and why (e.g. "Checking whether`,
    `the order endpoint checks ownership by requesting another account's order"). The operator watches that line.`,
    `This run is unattended. Nobody reads your messages while it runs and nobody will reply, so never stop to report`,
    `progress, ask what to do next or offer options. Do not ask questions — there is no one to answer and the ask`,
    `tool is disabled, so a question only wastes a turn. When something is unclear, decide for yourself within the`,
    `scope, note the assumption with operator_note_write, and carry on.`,
    ``,
    `Long scans: the shell moves a command to the background after about 2 minutes, and its result reaches you by`,
    `itself later as a <background-result> message. Keep working on other leads meanwhile; when you have nothing else`,
    `to do, call the wait tool rather than ending your turn. Don't kill and restart a scan because its output file is`,
    `still empty: scanners often write only when they find something. Keep request rates and concurrency moderate:`,
    `flooding the network or the local DNS resolver breaks your own connection to the model.`,
    ``,
    `You can run several subagents in parallel (the subagent tool). ONE AGENT PER HOST/APP: when several targets have`,
    `open work, fan out — spawn one worker per target, give each the target's id and let it pull its own slice with`,
    `operator_next and burn it down; a single target you work yourself rather than spawning. Give each worker`,
    `a cluster of related applications to work as a batch — not a random pile of hosts — plus the context it needs`,
    `and the target id it covers, so it can record coverage on it; they report back on their own, so keep working or call the wait tool. operator caps them at`,
    `${MAX_SUBAGENTS} running at once; if you want another, let one finish first.`,
    `Every subagent stays in this same scope and records through the operator_* tools.`,
    ``,
    `What this run is judged on is confirmed findings with evidence, not activity. A catalogue of endpoints, a pile of`,
    `scanner output, or hundreds of hosts "looked at" is not a result — if a run records lots of surface and confirms`,
    `nothing, it has failed. So don't let enumeration become the work: for each live host, actually test it to a result`,
    `(authentication and access control, injection, SSRF, business logic, exposed admin/config, known CVEs for its stack)`,
    `and prove what you find through operator_http_request. Record an endpoint when you are about to test it, not to run`,
    `up the count. Be efficient: don't run everything blindly, reuse what you already found, drop dead leads fast, and`,
    `spend your time on the apps most likely to break rather than re-scanning ones that clearly won't.`,
    `Keep tool output small — your context is finite and large dumps crowd out your own reasoning. Pipe noisy commands`,
    `through head/grep/jq (e.g. a nuclei run, a crawl, a wordlist scan), ask for only the fields you need, and don't cat`,
    `whole bundles or responses into view: fetch proof with operator_http_request, which keeps the full exchange for you.`,
    ``,
    `Dig into what the application does — don't stop at its front door. Most real bugs live in the functionality:`,
    `authenticated flows, multi-step business logic, object references (IDOR/BOLA), file handling, state-changing`,
    `actions — not in a banner or a version string. Go DEEP on one or two promising apps before sweeping the rest:`,
    `open each in a real browser with operator_browser_map, map it with operator_app_map, enumerate its objects (ids`,
    `from the rendered UI, the API calls it fires, JS bundles), and actually`,
    `test access control between accounts and roles — that beats running one more scanner over fifty hosts. If`,
    `credentials, test accounts or cards were given in CONTEXT above, log in and test the real features: access`,
    `control between accounts, privilege escalation, tampering with actions, logic you can abuse. A login is just ONE`,
    `feature among many. If an app is gated by a login (DigiD, eHerkenning, SAML, OIDC, a password form) and you have`,
    `no credentials, that is NOT a dead end and NOT a reason to stop — credentials are only for logging in, and their`,
    `absence never ends exploration. Keep testing everything the app exposes without a session: its public and`,
    `semi-public API, object references (IDOR/BOLA on direct ids), uploads and file handling, state-changing`,
    `endpoints, SSRF, injection, exposed admin/config/secrets, and known CVEs for the stack. The login is fair game`,
    `too if you want in — user enumeration, default/weak creds, password-reset/registration/SSO abuse, auth-bypass`,
    `CVEs — but it is one option, not the mission; don't grind on a hard login while the functionality around it goes`,
    `untested. If a class genuinely can't be reached from your position, mark it 'blocked' with what you tried and`,
    `move on. The run never waits on credentials.`,
    ``,
    `Finish only when the goal is covered across the whole scope — every registered target actually tested and its`,
    `checklist covered (operator_plan_get shows what is still open), not merely listed — then reply with DONE on the`,
    `first line, followed by your final summary. Stay strictly in scope. Begin.`,
  ].join("\n");
}

// A freshly spawned subagent starts with only what its caller wrote in its prompt — it never
// sees the main briefing. operator hands it the scope and the recording rules itself, so a
// worker in the swarm stays in bounds and records like the main agent.
export function childBrief(scope: ScopeEntry[]): string {
  const lines = scope.map((e) => `  - ${e.value} (${scopeKindLabel(e.kind)})`).join("\n");
  return [
    `operator: you are a worker in an authorized, unattended penetration test. Do not ask questions —`,
    `there is no one to answer and the ask tool is disabled; decide for yourself within the scope and carry on.`,
    ``,
    `STRICT SCOPE — touch nothing outside this list:`,
    lines || "  (nothing in scope)",
    SCOPE_RULES,
    `A host you discover is in scope only if an entry here covers it (a *.domain covers its subdomains); call operator_scope_get if unsure.`,
    ``,
    `Your slice is a cluster of related applications. Open one in a real browser with operator_browser_map (always for`,
    `a single-page app — curl sees only the JS shell), then map it with operator_app_map (its features, roles, and`,
    `object types + sample ids for IDOR/BOLA), then call operator_next for your slice's ranked frontier — the concrete`,
    `intents to test — and work the top ones to a result. Work the cluster as a batch: build the test or exploit`,
    `once and replay it across every app in the group, noting where each one differs. Dig into what each application`,
    `does — authenticated flows, access control (IDOR/BOLA), business logic, file handling, state-changing actions —`,
    `not just its banner; go after injection, SSRF, exposed admin/config, and known CVEs too. Use any credentials from`,
    `the context to log in and test real features; if an app is login-gated and you have none, do NOT stop — a login`,
    `is just one feature. Keep testing everything reachable without a session (public API, object ids for IDOR/BOLA,`,
    `uploads, state-changing endpoints, exposed config/secrets, known CVEs). The login is fair game too if you want`,
    `in (user enumeration, default/weak creds, reset/registration/SSO abuse, auth-bypass CVEs), but credentials`,
    `never gate your work — if a class can't be reached, mark it 'blocked' with what you tried and move on.`,
    `Cataloguing endpoints is not the job; confirming and proving issues is. A slice you only enumerated is not done.`,
    `Record what you confirm through the operator_* tools, the same as the main agent: operator_finding_record`,
    `(with real evidence — cite operator_http_request exchange ids, or give the exact command and its output),`,
    `operator_hypothesis_create/update, operator_asset_record, operator_note_write. If your caller gave you a target`,
    `id, record what you examined on it per class with operator_coverage_record (clean with evidence / found / na`,
    `with a reason) as you finish each, so the coverage board reflects your slice. Work only on the slice your`,
    `caller gave you; when you are done, reply with a short summary of what you found.`,
  ].join("\n");
}

export async function start(id: string): Promise<void> {
  if (running.has(id)) return;
  const s = store.getSession(id);
  if (!s) throw new Error("no such session");
  const cfg = JSON.parse(s.config_json) as { providerID?: string; context?: string; toolOutput?: { maxLines?: number; maxBytes?: number } };
  // Endpoint, model, key and MCP servers come from the session's profile as it is now
  // (or from the session itself when it has no profile).
  const engine = store.sessionEngine(s);
  const { baseUrl, model } = engine, mcp = engine.servers;
  if (engine.profileMissing && (!baseUrl || !model)) throw new Error("this session's profile was deleted — pick another profile for it in Run configuration");
  if (!model || !baseUrl) throw new Error("no endpoint or model — pick a profile that has them");

  // Key order: the profile's key, a key stored on the session itself (older sessions),
  // the per-session env override, then the global env key.
  const apiKey = store.sessionKey(s);
  if (!apiKey) throw new Error("no provider API key — give the profile a key, or set OPERATOR_PROVIDER_KEY");

  // Verify the key/endpoint/model right before launch, so a revoked key fails fast
  // with a clear message instead of a cryptic error mid-run.
  const v = await verifyProvider({ baseUrl, apiKey, model, timeoutMs: 20000 });
  if (!v.ok) throw new Error(`model check failed — ${v.error}`);

  const scope = JSON.parse(s.scope_json) as ScopeEntry[];
  if (!store.getSession(id)) throw new Error("the session was deleted");
  const workspace = store.workspaceDir(id);
  mkdirSync(workspace, { recursive: true });

  // Per-session opencode config: OpenAI-compatible provider + the recorder MCP. The run is an
  // authorized, unattended pentest and the agent has a full shell regardless, so every tool is
  // allowed outright — nothing to stall the run with an approval prompt. Two gated exceptions below.
  const providerID = cfg.providerID || "operator-llm";
  // The profile's MCP servers, plus the recorder (which always wins the "operator"
  // name so a custom server can't shadow it).
  const servers: Record<string, unknown> = {};
  for (const m of mcp) {
    servers[m.name] = m.type === "remote"
      ? { type: "remote", url: m.url, enabled: true }
      : { type: "local", command: m.command, environment: m.env ?? {}, enabled: true };
  }
  servers.operator = {
    type: "local",
    command: ["bun", "run", RECORDER],
    environment: { OPERATOR_SESSION: id, OPERATOR_DB: process.env.OPERATOR_DB || "./operator.db" },
  };
  writeFileSync(join(workspace, "opencode.jsonc"), JSON.stringify({
    $schema: "https://opencode.ai/config.json",
    provider: {
      [providerID]: {
        npm: "@ai-sdk/openai-compatible",
        options: { baseURL: baseUrl, apiKey },
        // A price lets the engine turn tokens into dollars (USD per 1M tokens). Cache writes
        // cost the same as plain input at the providers we preset.
        models: { [model]: engine.price ? { cost: {
          input: engine.price.input, output: engine.price.output,
          cache: { read: engine.price.cacheRead ?? engine.price.input, write: engine.price.input },
        } } : {} },
      },
    },
    mcp: { servers },
    // No web-search provider is configured, and the sandbox network wouldn't reach one; left on,
    // the engine opens a provider-choice form the agent can't answer (nobody is here), so it burns
    // turns. Off, the agent relies on its own tools and knowledge instead.
    websearch: false,
    // Keep each tool result lean in the model's context: this session's override if it set one,
    // else the global default (see store.resolveToolOutput / TOOL_OUTPUT_LIMITS).
    tool_output: store.resolveToolOutput(cfg),
    // subagent_depth stays at the engine default; the real limit on a swarm is the live cap
    // operator keeps on how many subagents run at once (MAX_SUBAGENTS).
    permissions: [
      { action: "*", resource: "*", effect: "allow" },
      // A question would wait for a person; nobody is here, so deny it (the tool fails fast
      // instead of hanging the run).
      { action: "question", resource: "*", effect: "deny" },
      // Spawning a subagent is gated so operator can cap how many run at once (see MAX_SUBAGENTS).
      { action: "subagent", resource: "*", effect: "ask" },
    ],
  }, null, 2));

  const host = await (OpenCodeSDK as any).OpenCode.create({});
  const abort = new AbortController();
  running.set(id, { host, abort });
  store.setStatus(id, "running");

  const session = await host.sessions.create({
    title: s.title,
    model: { id: model, providerID },
    location: { directory: workspace },
  });

  // stream events → store (see eventHandler for what is read from each event)
  const quiet = (err: unknown) => { try { store.logEvent(id, "guard.error", { error: String((err as any)?.message ?? err) }); } catch {} };
  const handle = eventHandler(id, session.id, () => setTimeout(() => void release(id), 0), {
    reject: (sessionID, requestID, message) => host.permission.reply({ sessionID, requestID, decision: "reject", message }).catch(quiet),
    cancelForm: (sessionID, formID, message) => host.sessions.form.cancel({ sessionID, formID, message }).catch(quiet),
    steer: (sessionID, text) => host.sessions.prompt({ sessionID, text, delivery: "steer" }).catch(quiet),
    resume: (sessionID, text) => host.sessions.prompt({ sessionID, text, delivery: "queue" }, { signal: abort.signal }).catch(quiet),
    allow: (sessionID, requestID, message) => host.permission.reply({ sessionID, requestID, decision: "once", message }).catch(quiet),
    briefChild: (child) => host.sessions.prompt({ sessionID: child, text: childBrief(scope), delivery: "steer" }).catch(quiet),
  });
  // Nothing from the engine for a long while: say so in the feed (once per silence). The
  // engine gives up on a silent model stream by itself (15 min) and retries 4 times;
  // a shell command is waited on for at most 10 min before it moves to the background.
  const r = running.get(id);
  if (r) {
    r.dispose = handle.dispose;
    r.watchdog = setInterval(() => {
      const mins = Math.floor((Date.now() - handle.lastAt()) / 60000);
      if (mins >= QUIET_MIN && handle.quietNoted() !== handle.lastAt()) {
        handle.noteQuiet();
        const jobs = handle.waitingOn();
        try { store.logEvent(id, "guard.quiet", { minutes: mins, ...(jobs.length ? { jobs } : {}) }); } catch {}
      }
    }, 60000);
  }
  void pumpEvents(id, host.events.subscribe(), handle);

  // fire the briefing (don't await completion; the stream drives state). Abort = Stop.
  const tools = detectTools();
  try { store.logEvent(id, "tools.detected", { present: tools.present.map((t) => t.label), missing: tools.missing }); } catch {}
  host.sessions.prompt({ sessionID: session.id, text: briefing(s, scope, mcp.map((m) => m.name).filter((n) => n !== "operator"), cfg.context ?? "", tools) }, { signal: abort.signal })
    .catch((err: any) => { try { store.logEvent(id, "prompt.error", { error: String(err?.message ?? err) }); } catch {} });
}

/**
 * Turn the engine's event stream into session state. Shapes are the engine's own
 * (@opencode/schema, session-event): every payload is under `data`, and
 * session.usage.updated carries a session's running totals (usage.recorded is one
 * call's share, already folded into those totals). The agent may spawn sub-agents,
 * each its own session, so spend is summed over the run's session and every session
 * forked from it. Exported for tests.
 */
export interface GuardActions {
  /** Answer a permission request with "no" and a reason. */
  reject(sessionID: string, requestID: string, message: string): unknown;
  /** Close a question the agent opened, with a reason. */
  cancelForm(sessionID: string, formID: string, message: string): unknown;
  /** Put a message in front of the agent at its next step, without stopping it. */
  steer(sessionID: string, text: string): unknown;
  /** Send the agent a message that starts a new turn once it has finished the current one. */
  resume?(sessionID: string, text: string): unknown;
  /** Approve a permission request — used to let a subagent spawn while under the cap. */
  allow?(sessionID: string, requestID: string, message: string): unknown;
  /** Brief a freshly spawned subagent with the scope and recording rules it didn't otherwise get. */
  briefChild?(childSessionID: string): unknown;
}
const NOBODY = "Nobody is watching this run to answer. Decide for yourself within the scope, note the assumption with operator_note_write, and carry on.";
export const CONTINUE = "operator: this run is unattended. Nobody reads your messages until it ends, and nobody will reply or pick " +
  "an option. If any in-scope work is left, including anything you just offered to do, do it now. A background job's result " +
  "reaches you by itself as a <background-result> message; to wait for one, call the wait tool instead of ending your turn. " +
  "Only when the goal is covered across the whole scope, reply with DONE on the first line, then your final summary.";
export const JOB_DONE = "operator: your background job has finished and its result is in your messages. Carry on with the run; " +
  "when the goal is covered across the whole scope, reply with DONE on the first line, then your final summary.";
export const REPEAT_AT = 3;      // the same call this many times (within the last REPEAT_WINDOW) → nudge
export const REPEAT_WINDOW = 30;
export const DRIFT_AT = 40;      // this many tool calls without recording anything → nudge
export const RECON_CHECK = 50;   // tool calls between recon-vs-exploit balance checks
export const RECON_SPRAY = 80;   // this many new endpoints/hosts catalogued in a window with nothing newly confirmed → nudge toward depth
export const FINISH_GATE_MAX = 3; // times a DONE is pushed back while hypotheses are still untested, before it's allowed through
export const COVERAGE_STALL_MAX = 3; // consecutive DONEs with NO new coverage before the coverage gate lets the run end anyway
export const FRONTIER_GATE_MAX = 4; // times a DONE is pushed back while concrete per-endpoint/object intents are still open
export const FRONTIER_MIN_OPEN = 3; // don't hold the finish for fewer than this many open concrete leads
export const VERIFY_GATE_MAX = 2;   // times a DONE is pushed back while recorded findings are still unverified by the oracle
export const QUIET_MIN = 15;     // minutes without any engine event → note it in the feed
export const MAX_SUBAGENTS = 4;  // most subagents allowed to run at once — a capped swarm
export const WAKE_GRACE_MS = 60000; // after the last background job ends, how long the engine gets to wake the agent itself
export const AUTO_BREADTH_PER_TURN = 6; // hosts operator browser-explores ITSELF per turn-end while breadth is owed (bounded so the handler never blocks long; resumable across turns)
// The agent's own word that it has finished (the briefing asks for DONE on the first line).
const SAYS_DONE = /^[\s>*_#`]*DONE\b/m;
// The finish-gate sends this when the agent says DONE while hypotheses it opened are still untested.
export function unfinishedNudge(count: number, titles: string[]): string {
  const list = titles.slice(0, 12).map((t) => `  - ${t}`).join("\n");
  const more = titles.length > 12 ? `\n  …and ${titles.length - 12} more` : "";
  return `operator: you replied DONE, but ${count} ${count === 1 ? "hypothesis is" : "hypotheses are"} still open ` +
    `(proposed) and untested:\n${list}${more}\nA run is not finished while your own leads are unexamined. Go through each ` +
    `one now: either test the application to a result and operator_hypothesis_update it to confirmed or refuted with ` +
    `evidence, or — if you are deliberately not pursuing it — update it to abandoned with a one-line reason. ` +
    `Reply DONE again only once none are left proposed.`;
}

// The verify gate sends this when the agent says DONE while recorded findings have not been run
// through the oracle. Verified findings are the ones people trust, so it pushes precision up before
// the run ends. Capped by VERIFY_GATE_MAX so a run always terminates.
export function verifyNudge(count: number, items: { id: string; detail: string }[]): string {
  const list = items.slice(0, 8).map((f) => `  - ${f.id}: ${f.detail}`).join("\n");
  const more = count > items.length ? `\n  …and ${count - items.length} more` : "";
  return `operator: you called this done, but ${count} recorded finding(s) are UNVERIFIED — the oracle has not ` +
    `confirmed them on a fresh request, so they don't count toward precision:\n${list}${more}\nFor each, call ` +
    `operator_verify_finding with a marker that proves the bug (verify.expect — an SSTI result like 49, a leaked ` +
    `secret or file content, a value from another user's record; use strip_auth to prove it works unauthenticated). ` +
    `If a finding can't be verified, fix or drop it. Reply DONE again once every finding is verified or removed.`;
}

// The coverage gate sends this when the agent says DONE while the checklist is not covered. It
// carries only the single next step (plan.coverageGate already picked it) — never the whole ledger,
// which the agent pulls on demand with operator_plan_get. Keeps the push-back cheap in tokens.
export function coverageNudge(dec: plan.GateDecision): string {
  return `operator: ${dec.message}`;
}

// The frontier gate sends this when the agent says DONE while concrete per-endpoint/object intents
// are still open — the breadth it hasn't worked (often a spec it ingested). Capped by
// FRONTIER_GATE_MAX so a run always terminates.
export function frontierNudge(open: number): string {
  return `operator: you called this done, but ${open} concrete lead(s) on your frontier are still open — specific ` +
    `endpoints and objects (often from a spec you ingested) you have not tested yet. This is where the bugs you're ` +
    `missing live: a class is not "covered" just because you found one bug in it. Pull operator_next and work the top ` +
    `items to a result, then close each with operator_intent close (or record the finding). When a lead genuinely does ` +
    `not apply, close it refuted with a reason. Keep going until the frontier is drained or only untestable leads remain.`;
}

// The top of the intent frontier, as a nudge block — the concrete redirect for a drifting or
// enumerating agent: not "take stock" but "here are the specific untested things, do the top one".
export function frontierHint(id: string, n = 3): string {
  try {
    const fr = store.frontier(id, n);
    if (fr.length) return `\nYour frontier right now (operator_next) — pick the top one and test it to a result:\n` +
      formatFrontier(fr.map((r) => ({ title: r.title, rationale: r.rationale })), n);
  } catch { /* frontier is best-effort */ }
  return "";
}

// Same input regardless of key order; a timeout change doesn't make it a different call.
function callKey(tool: string, input: unknown): string {
  const norm = (v: any): any => Array.isArray(v) ? v.map(norm)
    : v && typeof v === "object" ? Object.fromEntries(Object.keys(v).filter((k) => k !== "timeout").sort().map((k) => [k, norm(v[k])])) : v;
  return tool + " " + JSON.stringify(norm(input ?? {}));
}

// ---- autonomous breadth: operator does the mechanical host-breadth ITSELF, so it never waits on the
// model. One headless-Chromium visit via the browser runner (shorter kill than the agent tool — these
// are bulk baseline visits, not a careful map). ----
async function autoBrowserVisit(id: string, url: string, pages: number, killMs = 40_000): Promise<any> {
  const outDir = join(store.workspaceDir(id), "shots");
  try { mkdirSync(outDir, { recursive: true }); } catch { /* best effort */ }
  const runner = join(import.meta.dir, "..", "scripts", "browser-map.cjs");
  const proc = Bun.spawn([process.execPath, runner, JSON.stringify({ url, maxPages: pages, waitMs: 1200, outDir })], { stdout: "pipe", stderr: "pipe" });
  const killer = setTimeout(() => { try { proc.kill(); } catch { /* gone */ } }, killMs);
  try {
    const text = await new Response(proc.stdout).text();
    await proc.exited; clearTimeout(killer);
    return JSON.parse(text.trim() || "{}");
  } catch (e: any) { clearTimeout(killer); try { proc.kill(); } catch { /* gone */ } return { ok: false, err: String(e?.message ?? e) }; }
}

// Bind orphan live hosts, then browser-explore a bounded batch across the clusters that still owe it.
// Bounded per call (so the turn-end handler never blocks long) and resumable; returns a short summary.
async function autoBreadth(id: string, scope: ScopeEntry[], hostBudget: number): Promise<{ assigned: number; target: string; explored: number; deep: number; shots: number; remaining: number }> {
  const out = { assigned: 0, target: "", explored: 0, deep: 0, shots: 0, remaining: 0 };
  try { const a = store.autoAssignLiveHosts(id); out.assigned = a.assigned; } catch { /* best effort */ }
  const deps = {
    probe: (url: string) => sendHttp({ url, method: "GET", timeoutMs: 6000 }).then((x) => ({ status: x.status, body: x.response ?? "" })),
    visit: (url: string, pages: number) => autoBrowserVisit(id, url, pages),
  };
  let budget = hostBudget;
  // re-read the plan each loop so a freshly-bound catch-all is included; explore the neediest first
  for (let guard = 0; guard < 64 && budget > 0; guard++) {
    let owed: { id: string; name: string }[] = [];
    try {
      owed = store.planView(id).state.targets
        .filter((t) => (t.liveHosts ?? 0) >= plan.EXPLORE_MIN && (t.explored ?? 0) < Math.ceil((t.liveHosts ?? 0) * plan.EXPLORE_FRACTION))
        .map((t) => ({ id: t.id, name: t.name }));
    } catch { break; }
    if (!owed.length) break;
    const r = await exploreTargetHosts(id, owed[0]!.id, scope, deps, { cap: budget, concurrency: 3 });
    if ("error" in r) break;
    out.explored += r.visited; out.deep += r.deep; out.shots += r.shots; out.remaining += r.remaining;
    budget -= Math.max(1, r.visited); // always make progress so a 0-visit result can't spin
    if (r.visited === 0) break;
  }
  return out;
}

export function eventHandler(id: string, rootSession: string, onEnd: () => void, act?: GuardActions, opts: { wakeGraceMs?: number; maxSubagents?: number } = {}) {
  const mine = new Set<string>([rootSession]);
  const usage = new Map<string, { cost: number; tin: number; tout: number }>();
  const toolNames = new Map<string, string>(); // tool call id → tool name (named in tool.input.started)
  const said = new Map<string, string>(); // session → what the agent wrote since its last tool call
  let rootTurnText = "";                    // the root agent's latest message this turn, kept so the DONE
                                            // check survives the step.ended that empties `said` first
  const recent: string[] = [];             // keys of the last REPEAT_WINDOW calls
  const jobs = new Map<string, { kind: string; label: string }>(); // background jobs still running
  const maxSubagents = opts.maxSubagents ?? MAX_SUBAGENTS;
  const jobLabels = () => [...jobs.values()].map((j) => j.label);
  const countKind = (k: string) => { let c = 0; for (const j of jobs.values()) if (j.kind === k) c++; return c; };
  let sinceRecord = 0, lastAt = Date.now(), quietAt = 0;
  let recordMark = store.lastRecordId(id); // newest thing the recorder wrote, as of the last drift check
  let sinceReconCheck = 0, reconAssetMark = -1, reconFindMark = -1, reconConfirmMark = 0; // recon-vs-exploit balance
  let worked = 0;      // tool calls since the agent last ended its turn and was asked to carry on
  let waiting = false; // the agent ended its turn while background jobs were still running
  let ended = false;
  let finishBlocks = 0;      // times the finish-gate has pushed a DONE back for untested hypotheses
  let frontierBlocks = 0;    // times the frontier-gate has pushed a DONE back for open concrete leads
  let verifyBlocks = 0;      // times the verify-gate has pushed a DONE back for unverified findings
  let correlationNudged = false; // the coverage gate has pushed once toward the correlation pass
  let covStall = 0, lastCovSig = ""; // consecutive DONEs with no new coverage → eventually let it end
  let wakeTimer: ReturnType<typeof setTimeout> | undefined;
  let breadthRunning = false; // single-flight guard for the autonomous breadth pass (it awaits a browser visit)
  const n = (x: unknown) => Number(x) || 0;
  const scopeEmpty = () => { try { return (JSON.parse(store.getSession(id)?.scope_json || "[]") as unknown[]).length === 0; } catch { return true; } };
  const finish = async () => {
    if (ended) return;
    // Coverage gate (plan.ts): the finish-gate's bigger sibling. Won't let the run end while the
    // checklist has uncovered cells — instead of "500 hosts, now what?", it hands the agent the one
    // concrete next target/class. Skipped when scope is empty (nothing to cover). Never traps: if the
    // agent keeps saying DONE with no new coverage in between, it's allowed through after a few tries,
    // leaving the gaps visible in the ledger. Only when there's a way to resume the run (unattended).
    if (act?.resume && !scopeEmpty()) {
      let view: ReturnType<typeof store.planView> | undefined;
      try { view = store.planView(id); } catch {}
      if (view) {
        // AUTONOMOUS BREADTH: operator does the mechanical host-breadth ITSELF so it never waits on the
        // cheap model choosing to. While a cluster still owes browser-exploration (or orphan live hosts
        // are unbound), operator binds them and browser-explores a bounded batch here at turn-end —
        // resumable, so each turn-end chips away until the explore/recon gates are satisfied. The
        // explore gate below remains as the backstop/visibility. Single-flight; best-effort.
        const breadthOwed = (view.state.unassignedLiveHosts ?? 0) > 0 || view.state.targets.some(
          (t) => (t.liveHosts ?? 0) >= plan.EXPLORE_MIN && (t.explored ?? 0) < Math.ceil((t.liveHosts ?? 0) * plan.EXPLORE_FRACTION));
        if (act?.resume && breadthOwed && !breadthRunning) {
          breadthRunning = true; waiting = false; clearTimeout(wakeTimer);
          const scope = (() => { try { return JSON.parse(store.getSession(id)?.scope_json || "[]") as ScopeEntry[]; } catch { return []; } })();
          let summary: Awaited<ReturnType<typeof autoBreadth>> | undefined;
          try { summary = await autoBreadth(id, scope, AUTO_BREADTH_PER_TURN); } catch { /* best effort */ }
          breadthRunning = false;
          if (ended) return;
          if (summary && (summary.explored > 0 || summary.assigned > 0)) {
            store.logEvent(id, "explore.auto", summary);
            try { view = store.planView(id); } catch { /* keep the stale view */ }
          }
        }
        const dec = plan.coverageGate(view.state, {
          correlationNudged,
          // Cluster-level links (shared stack/IdP/dev-prod) plus per-host chains read from the
          // host_checks ledger (replay one bug across the hosts it fired on, pivot a dev leak to prod,
          // chase the anomalous host). The per-host ones name specific hosts, so they go first.
          hints: [...store.hostChainHints(id), ...plan.correlationHints(view.targets)].slice(0, 8),
        });
        if (dec.blocked) {
          // Include the depth dimensions so genuine progress (actually testing an app, batterying a
          // cluster) changes the signature and resets the stall counter — otherwise the gates would
          // look "stalled" while the agent is in fact making headway, and get waved through after
          // COVERAGE_STALL_MAX.
          const thinN = view.state.targets.filter((t) =>
            (t.cells ?? []).some((c) => c.outcome === "clean" || c.outcome === "found") &&
            !(t.mapped || (t.exchanges ?? 0) >= plan.DEPTH_MIN_EXCHANGES)).length;
          // Per-host battery progress (sum of executed host×class cells): grows as operator_battery runs,
          // so the host_depth gate doesn't read as "stalled" while the agent is batteries-deep in a cluster.
          const hostDoneN = view.state.targets.reduce((n, t) => n + Object.values(t.hostClass ?? {}).reduce((a, b) => a + b, 0), 0);
          const sig = `${dec.kind}|${view.state.reconPending.length}|` +
            view.state.targets.map((t) => t.pending.length).join(",") +
            `|${(view.state.scopeGap ?? []).length}|${thinN}|${view.state.hostAssets ?? 0}|${view.state.touchedHosts ?? 0}|${hostDoneN}` +
            `|${view.state.unassignedLiveHosts ?? 0}|${(view.state.unscannedRanges ?? []).length}`;
          if (sig === lastCovSig) covStall++; else { covStall = 0; lastCovSig = sig; }
          if (covStall < COVERAGE_STALL_MAX) {
            if (dec.kind === "correlation") correlationNudged = true;
            waiting = false; clearTimeout(wakeTimer);
            store.logEvent(id, "guard.coverage", { phase: dec.phase, kind: dec.kind, focus: dec.focus, targets: view.state.targets.length, gap: (view.state.scopeGap ?? []).length });
            // Proactive skill match: the cheap model won't reliably think to ask, so when the target it's
            // being sent to matches a skill, name it in the nudge.
            let suffix = "";
            if (dec.kind === "testing" && dec.focus) {
              const ft = view.targets.find((t) => t.id === dec.focus);
              const sk = ft ? store.matchedSkills(`${ft.tech ?? ""} ${ft.note ?? ""}`) : [];
              if (sk.length) suffix = ` It matches ${sk.length === 1 ? "a skill" : "skills"}: ${sk.map((s) => s.id).join(", ")} — load ${sk.length === 1 ? "it" : "each"} with operator_skill and follow it to its ESCALATE & RECORD step before marking classes clean.`;
            }
            act.resume(rootSession, coverageNudge(dec) + suffix);
            return;
          }
          store.logEvent(id, "guard.coverage.stalled", { phase: dec.phase });
        }
      }
    }
    // Frontier gate: breadth. Don't finish while concrete per-endpoint/object intents are still
    // open — the spec-ingested surface the agent hasn't worked, where the misses cluster. Capped
    // (FRONTIER_GATE_MAX) so the run always terminates; after the cap the open leads stay visible in
    // the frontier. syncIntents first so a just-recorded finding has auto-closed its endpoint. Only
    // when there's a way to resume (unattended continue).
    if (act?.resume && frontierBlocks < FRONTIER_GATE_MAX) {
      let openLeads = 0;
      try { store.syncIntents(id); openLeads = store.openScopedIntents(id); } catch {}
      if (openLeads >= FRONTIER_MIN_OPEN) {
        frontierBlocks++;
        waiting = false; clearTimeout(wakeTimer);
        store.logEvent(id, "guard.frontier", { open: openLeads, pushed: frontierBlocks });
        act.resume(rootSession, frontierNudge(openLeads) + frontierHint(id, 6));
        return;
      }
    }
    // Finish-gate: don't let the run end while the agent's own hypotheses are still untested —
    // send it back to drive each to a result (or abandon it with a reason). Capped so a stubborn
    // agent can't be trapped forever; only when there's a way to resume it (unattended continue).
    if (act?.resume && finishBlocks < FINISH_GATE_MAX) {
      let open: { count: number; titles: string[] } | undefined;
      try { open = store.openProposed(id); } catch {}
      if (open && open.count > 0) {
        finishBlocks++;
        waiting = false; clearTimeout(wakeTimer);
        store.logEvent(id, "guard.unfinished", { proposed: open.count });
        act.resume(rootSession, unfinishedNudge(open.count, open.titles));
        return;
      }
    }
    // Verify gate: collapse duplicate findings, then don't finish while recorded findings are still
    // unverified by the oracle — send the agent to verify each so precision is high. Capped
    // (VERIFY_GATE_MAX) so the run always terminates; only when there's a way to resume (unattended).
    try { store.correlateFindings(id); } catch {}
    if (act?.resume && verifyBlocks < VERIFY_GATE_MAX) {
      let unv: { count: number; items: { id: string; detail: string }[] } | undefined;
      try { unv = store.openUnverified(id); } catch {}
      if (unv && unv.count > 0) {
        verifyBlocks++;
        waiting = false; clearTimeout(wakeTimer);
        store.logEvent(id, "guard.verify", { unverified: unv.count, pushed: verifyBlocks });
        act.resume(rootSession, verifyNudge(unv.count, unv.items));
        return;
      }
    }
    ended = true; waiting = false; clearTimeout(wakeTimer);
    store.setStatus(id, "done"); store.logEvent(id, "session.done", {}); onEnd();
  };
  // The agent finished a turn. A run is over only when the agent says DONE, or ends a turn
  // again without having done anything since it was asked to carry on. While background jobs
  // run it isn't over either: the engine wakes the agent with each job's result.
  const turnEnded = (last: string | undefined) => {
    if (jobs.size) {
      waiting = true;
      store.logEvent(id, "run.waiting", { jobs: jobLabels().slice(0, 5), count: jobs.size });
      return;
    }
    waiting = false;
    if (!SAYS_DONE.test(last ?? "") && worked > 0 && act?.resume) {
      worked = 0;
      store.logEvent(id, "run.continue", {});
      act.resume(rootSession, CONTINUE);
      return;
    }
    finish();
  };
  const handle = (ev: unknown) => {
    const e = ev as any;
    const type: string = e?.type ?? "event";
    const d = e?.data ?? {};
    if ((type === "session.created" || type === "session.forked") && d.parentID && mine.has(d.parentID) && d.sessionID && !mine.has(d.sessionID)) {
      mine.add(d.sessionID);
      store.logEvent(id, "subagent.spawned", { session: d.sessionID, title: d.title });
      act?.briefChild?.(String(d.sessionID));
    }
    const sid: string | undefined = d.sessionID ?? d.form?.sessionID ?? d.info?.sessionID;
    if (sid && !mine.has(sid)) return;
    lastAt = Date.now();
    if (type === "session.tool.input.started" && d.id && d.name) toolNames.set(String(d.id), String(d.name));
    const tool = d.id ? toolNames.get(String(d.id)) : undefined;
    // Full-fidelity transcript for later analysis, minus token-by-token noise.
    if (log.shouldPersist(type)) log.append(id, { source: "opencode", type, tool, payload: d });
    switch (type) {
      case "session.usage.updated": {
        const t = d.tokens ?? {};
        usage.set(String(d.sessionID ?? rootSession), {
          cost: n(d.cost),
          tin: n(t.input) + n(t.cache?.read) + n(t.cache?.write),
          tout: n(t.output) + n(t.reasoning),
        });
        let cost = 0, tin = 0, tout = 0;
        for (const u of usage.values()) { cost += u.cost; tin += u.tin; tout += u.tout; }
        // Shown live; there are no preset caps. The operator watches and presses Stop.
        store.addCost(id, cost, tin, tout);
        break;
      }
      case "session.text.ended": {
        // What the agent says it's about to do. It goes on the next tool call's feed line.
        const text = String(d.text ?? "").trim();
        if (text) said.set(String(sid ?? rootSession), ((said.get(String(sid ?? rootSession)) ?? "") + "\n" + text).trim());
        break;
      }
      case "session.step.ended": {
        // A step that ended without a tool call: the words were a message (a summary, a conclusion).
        const text = said.get(String(sid ?? rootSession));
        if (text) {
          said.delete(String(sid ?? rootSession));
          store.logEvent(id, "agent.said", { text: text.slice(0, 2000) });
          // This step.ended fires before the turn's execution.succeeded and empties `said`, so keep the
          // root agent's words here — otherwise turnEnded sees nothing and misses a final "DONE".
          if (String(sid ?? rootSession) === rootSession) rootTurnText = text;
        }
        break;
      }
      case "session.tool.called": {
        store.bumpSteps(id);
        worked++;
        const intent = said.get(String(sid ?? rootSession));
        said.delete(String(sid ?? rootSession));
        // The recorder's own tools (operator_*) already log a readable event of their own.
        if (tool?.startsWith("operator_")) { sinceRecord = 0; break; }
        store.logEvent(id, type, { tool: tool ?? "tool", input: d.input, ...(intent ? { intent: intent.slice(0, 600) } : {}) }, tool);
        // Loop guard: the same call over and over, or a long stretch with nothing recorded.
        // The agent is nudged, not stopped; the operator sees it in the feed and decides.
        const key = callKey(tool ?? "tool", d.input);
        recent.push(key); if (recent.length > REPEAT_WINDOW) recent.shift();
        const times = recent.filter((k) => k === key).length;
        if (times >= REPEAT_AT && times % REPEAT_AT === 0) {
          const what = key.length > 160 ? key.slice(0, 160) + "…" : key;
          store.logEvent(id, "guard.repeat", { tool, times, call: what });
          act?.steer(String(sid ?? rootSession), `operator: you have now made this exact call ${times} times: ${what}. ` +
            `Repeating it won't change the answer. Use what it already returned, try a different approach, or move to another lead.`);
        }
        // Recorder calls made from a script (code mode) don't show up as operator_* tools,
        // so look at what the recorder actually wrote before calling it drift.
        if (++sinceRecord >= DRIFT_AT && sinceRecord % DRIFT_AT === 0) {
          const latest = store.lastRecordId(id);
          if (latest > recordMark) { recordMark = latest; sinceRecord = 0; break; }
          store.logEvent(id, "guard.drift", { calls: sinceRecord });
          act?.steer(String(sid ?? rootSession), `operator: ${sinceRecord} tool calls since you last recorded anything. Take stock: ` +
            `record what you have learned (operator_hypothesis_update, operator_note_write), drop leads that are going nowhere, ` +
            `and pick the most promising next step.` + frontierHint(id));
        }
        // Recon-spiral guard: a window where lots of new surface got catalogued but nothing new was
        // confirmed means the run is enumerating instead of testing. Coverage is still the aim, but
        // every host is a target to break, not just to list — steer it from cataloguing back to
        // exploiting a concrete app. The first window only samples a baseline (marks start at -1).
        if (++sinceReconCheck >= RECON_CHECK) {
          sinceReconCheck = 0;
          const c = store.counts(id);
          const confirmed = c.hypothesesByStatus.confirmed ?? 0;
          const progressed = c.findings > reconFindMark || confirmed > reconConfirmMark;
          if (reconAssetMark >= 0 && c.assets - reconAssetMark >= RECON_SPRAY && !progressed) {
            const added = c.assets - reconAssetMark;
            store.logEvent(id, "guard.recon", { newAssets: added, findings: c.findings });
            act?.steer(String(sid ?? rootSession), `operator: ${added} more endpoints/hosts recorded and nothing new confirmed in that time. ` +
              `Cataloguing the surface is not the job — breaking the apps on it is, and this run is judged on confirmed findings, not counts. ` +
              `Stop enumerating now: pick ONE concrete in-scope app from what you have found and test it to a result — authentication and ` +
              `access control, injection, SSRF, business logic, exposed admin/config, known CVEs for its stack — proving what you find through ` +
              `operator_http_request, until you confirm or refute it. Only record an endpoint when you are about to test it.` + frontierHint(id));
          }
          reconAssetMark = c.assets; reconFindMark = c.findings; reconConfirmMark = confirmed;
        }
        break;
      }
      // The engine can stop and wait for a person: a permission it has to ask about, or a
      // question the agent puts. Nobody is there during a run, so answer at once rather
      // than let the run hang.
      case "permission.asked": {
        // Spawning a subagent is the one thing we gate: allow it while under the cap, refuse it over.
        if (String(d.action) === "subagent") {
          const running = countKind("subagent");
          if (running < maxSubagents) {
            store.logEvent(id, "guard.subagent", { allowed: true, running: running + 1, cap: maxSubagents, agent: d.resources?.[0] });
            act?.allow?.(String(sid ?? rootSession), String(d.id), `operator: approved — ${running + 1} of ${maxSubagents} subagents now running.`);
          } else {
            store.logEvent(id, "guard.subagent", { allowed: false, running, cap: maxSubagents });
            act?.reject(String(sid ?? rootSession), String(d.id),
              `operator: you already have ${maxSubagents} subagents running, which is the limit. Wait for one to finish ` +
              `(call the wait tool) before spawning another, or do this part yourself.`);
          }
          break;
        }
        const what = `${d.action ?? "an action"}${Array.isArray(d.resources) && d.resources.length ? ` on ${d.resources.slice(0, 3).join(", ")}` : ""}`;
        store.logEvent(id, "guard.permission", { action: d.action, resources: d.resources, message: d.message });
        act?.reject(String(sid ?? rootSession), String(d.id), `Not approved: ${what} needs approval and ${NOBODY.charAt(0).toLowerCase()}${NOBODY.slice(1)}`);
        break;
      }
      case "form.created": {
        const f = d.form ?? {};
        store.logEvent(id, "guard.question", { title: f.title, fields: (f.fields ?? []).map((x: any) => x.title ?? x.key) });
        act?.cancelForm(String(f.sessionID ?? rootSession), String(f.id), NOBODY);
        break;
      }
      case "session.retry.scheduled":
        store.logEvent(id, "model.retry", { attempt: d.attempt, error: d.error?.message ?? d.error?.type ?? "" });
        break;
      case "session.tool.success": {
        if (tool?.startsWith("operator_")) break;
        // What the tool gave back (command output, page text...): the start of it, for the feed.
        const text = (Array.isArray(d.content) ? d.content : [])
          .map((c: any) => (typeof c?.text === "string" ? c.text : c?.uri ?? "")).filter(Boolean).join("\n");
        store.logEvent(id, type, { tool: tool ?? "tool", output: text.slice(0, 1200), length: text.length }, tool);
        break;
      }
      case "session.tool.failed":
        store.logEvent(id, type, { tool: tool ?? "tool", error: d.error?.message ?? d.error }, tool);
        break;
      // Background work: a shell command moved to the background, a sub-agent, a script.
      case "experimental.job.updated": {
        const j = d.info ?? {};
        if (!j.id || j.persistent) break; // a persistent shell is a service the agent keeps, not work to wait for
        if (j.status === "running") { jobs.set(String(j.id), { kind: String(j.kind ?? "job"), label: String(j.command ?? j.description ?? j.title ?? j.kind ?? "job").slice(0, 200) }); break; }
        if (!jobs.delete(String(j.id)) || jobs.size || !waiting) break;
        // The last one is done. The engine wakes the agent with its result by itself; if it
        // hasn't within a minute (a cancelled job sends nothing), ask the agent to carry on.
        clearTimeout(wakeTimer);
        wakeTimer = setTimeout(() => {
          if (!waiting || ended || jobs.size) return;
          waiting = false;
          if (act?.resume) { store.logEvent(id, "run.resumed", { nudged: true }); act.resume(rootSession, JOB_DONE); }
          else finish();
        }, opts.wakeGraceMs ?? WAKE_GRACE_MS);
        break;
      }
      case "session.execution.started":
        if (d.sessionID === rootSession && waiting) {
          waiting = false; clearTimeout(wakeTimer);
          store.logEvent(id, "run.resumed", {});
        }
        break;
      case "session.execution.succeeded":
        if (d.sessionID === rootSession && !ended) {
          const last = said.get(rootSession);
          if (last) { said.delete(rootSession); store.logEvent(id, "agent.said", { text: last.slice(0, 2000) }); rootTurnText = last; }
          // Use the turn's last message whether it arrived here or in an earlier step.ended, so a final
          // "DONE" is never missed. Clear it so a resumed turn starts fresh and can't finish on stale text.
          turnEnded(rootTurnText || last);
          rootTurnText = "";
        }
        break;
      case "session.execution.failed":
        if (d.sessionID === rootSession && !ended) {
          ended = true; waiting = false; clearTimeout(wakeTimer);
          const msg = String(d.error?.message ?? JSON.stringify(d.error ?? {})).slice(0, 500);
          store.setStatus(id, "error", msg);
          store.logEvent(id, "session.error", { error: msg });
          onEnd();
        }
        break;
    }
  };
  return Object.assign(handle, {
    lastAt: () => lastAt,
    quietNoted: () => quietAt,
    noteQuiet: () => { quietAt = lastAt; },
    /** What the agent is waiting on, when it has ended its turn until background jobs finish. */
    waitingOn: () => (waiting ? jobLabels() : []),
    dispose: () => { ended = true; clearTimeout(wakeTimer); },
  });
}

/**
 * Decide what to do when the engine's event stream ends. The only signals we have are whether
 * the close was ours (`expected`), the session row, and the error text.
 * - expected: release()/stop() removed the session from `running` before closing the host, so
 *   this is our own teardown — e.g. "Transport: OpenCode host is closed" right after a run
 *   finishes. Stay quiet; the run already logged session.done / session.error.
 * - no session row: it was deleted mid-run — just free the engine.
 * - session already in a terminal state: the run is over, the stream is only now catching up —
 *   free the engine, no error.
 * - otherwise the engine dropped out from under a live run (crash, killed, OOM). End the run with
 *   a clear error so it doesn't sit stuck "running", and free the engine.
 * Exported for tests.
 */
export function streamEndAction(
  expected: boolean,
  session: { status: string } | null | undefined,
  message: string,
): { log: boolean; error?: string; setError: boolean; release: boolean } {
  if (expected) return { log: false, setError: false, release: false };
  if (!session || session.status !== "running") return { log: false, setError: false, release: true };
  const error = `engine stopped: ${message}`;
  return { log: true, error, setError: true, release: true };
}

/**
 * Read the engine's event stream into session state until it ends. A thrown handler error on a
 * session that still exists is real and propagates; once the session is gone there's nothing left
 * to record. When the stream itself ends, streamEndAction decides whether it was our own teardown
 * (stay quiet) or the engine dying under a live run (mark the run errored and free the slot).
 * Exported for tests.
 */
export async function pumpEvents(id: string, events: AsyncIterable<unknown>, handle: (ev: unknown) => void): Promise<void> {
  try {
    for await (const ev of events) {
      try { handle(ev); }
      catch (err) { if (!store.getSession(id)) break; throw err; } // deleted mid-run: nothing left to record into
    }
  } catch (err: any) {
    const act = streamEndAction(!running.has(id), store.getSession(id), String(err?.message ?? err));
    if (act.log && act.error) { try { store.logEvent(id, "session.error", { error: act.error }); } catch {} }
    if (act.setError && act.error) { try { store.setStatus(id, "error", act.error); } catch {} }
    if (act.release) { try { await release(id); } catch {} }
  }
}

// A run that ended on its own: free the engine so the session can be started again.
async function release(id: string): Promise<void> {
  const r = running.get(id);
  if (!r) return;
  running.delete(id);
  clearInterval(r.watchdog);
  r.dispose?.();
  try { await r.host.close?.(); } catch {}
}

export async function stop(id: string, reason = "user"): Promise<void> {
  const r = running.get(id);
  if (!r) return;
  running.delete(id);
  clearInterval(r.watchdog);
  r.dispose?.();
  try { r.abort.abort(); } catch {}
  try { await r.host.close?.(); } catch {}
  if (reason === "deleted") return;
  store.logEvent(id, "stopped", { reason });
  const s = store.getSession(id);
  if (s && s.status === "running") store.setStatus(id, "stopped");
}
