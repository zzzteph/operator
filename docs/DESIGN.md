# Operator — autonomous pentest operator (design)

> Working title: **operator**. Rename freely; it's a placeholder.
> Status: design draft, pre-code. Stack decided: **TypeScript / Bun**.

## 1. What it is

A web tool that runs **opencode** as an autonomous, fully-authorized pentest
operator. You give it a **scope** (hosts), **context** (creds, test cards,
logins, notes), and a **goal** ("treat this as a bug bounty / CTF"). opencode
decides everything else — what to probe, how to chain, how to optimise its
actions — using **boxcutter**'s tools as its hands. You watch it work on a
**hypothesis board**: every attack idea is a card with a status, its reasoning,
the commands it ran, findings, screenshots, and the chains it built. You can
stop it, run several sessions at once, and see what each one costs.

The hypothesis board is the product. It is the agent's own working memory,
externalised so a human can read it live.

## 2. Goals / non-goals

**Goals**
- opencode owns all pentest strategy. We never script the attack.
- Live visibility: hypotheses, findings, chains, screenshots, cost — all updating in real time.
- Multiple concurrent sessions, each independently configurable and stoppable.
- Per-session config: model, LLM gateway, MCP servers, scope, context, goal.

**Non-goals**
- Not a workflow engine. No wired step graphs (that's boxcutter's `serve`; this is the opposite).
- Not a boxcutter fork. boxcutter stays a standalone toolbox we bundle and call.
- No built-in "methodology." The method emerges from the model.

## 3. Architecture — three boxes, one job each

```
┌─────────────────────────────────────────────────────────────┐
│  operator  (this product — TypeScript / Bun)                 │
│  • web UI (session config, hypothesis board, cost, stop)     │
│  • orchestrator: drives opencode via its SDK                 │
│  • opencode plugin: recorder tools + scope-gated tool wrappers│
│  • store: sessions, hypotheses, findings, chains, events     │
└───────────────┬───────────────────────────┬─────────────────┘
                │ in-process SDK             │ bundled binaries
        ┌───────▼────────┐          ┌────────▼─────────┐
        │   opencode     │          │  hands (in-box)  │
        │   THE BRAIN    │  uses →  │ • upstream bins  │
        │ decides/chains/│          │ • Tier-A py lib  │
        │ optimises      │          │ • tools it writes│
        └────────────────┘          └──────────────────┘
```

- **operator** owns only the dumb guardrails (scope gate, kill switch) and the
  observability — including the live spend meter. Inside the fence, the agent is free.
- **opencode** owns what to test, in what order, how to chain, when to drop a
  dead lead. This is the intelligence. It also **writes
  its own tooling** for anything mechanical, so we pre-build as little as possible.
- **The hands** are not boxcutter's image. We **install the upstream binaries**
  ourselves and **vendor a small library of reused boxcutter code** (§5.1). No
  docker-in-docker, no callback server.

## 4. Driving opencode (verified against current opencode docs)

opencode's `@opencode/sdk` hosts the server **in-process** — no HTTP hop. The
orchestrator uses:

- `OpenCode.create({ plugins: [...] })` — one host, our plugins registered.
- `sessions.create({ location: { directory } })` — one scoped workspace per session.
- `sessions.prompt({ sessionID, text })` — seed the goal/scope/context.
- `events.subscribe()` — `AsyncIterable` event stream → we persist every step.
- `AbortSignal` on requests — the real **Stop** button; aborting ends the session.
- opencode tracks **token usage + cost per session** → the spend meter is a read.

Per-session config is a generated `opencode.jsonc` in that session's workspace:
`model`, `mcp.servers`, `permissions`, `agents`. (opencode is on "V2" config:
`mcp.servers`, `permissions`, `shell`/`subagent` — not the old V1 names.)

## 5. The agent's tools

All exposed as **opencode plugin tools** (`Plugin.define`, server plugin adds tools).

**Recorder tools — the board (the whole point):**
| Tool | Effect |
| --- | --- |
| `hypothesis.create(title, rationale)` | new card, status `proposed`, returns id |
| `hypothesis.update(id, status, evidence)` | `proposed`→`testing`→`confirmed`/`refuted`/`abandoned` |
| `finding.record(hypothesis_id, severity, detail, request, response)` | confirmed-evidence record |
| `chain.record(hypothesis_ids[], steps, impact)` | an attack chain across hypotheses |
| `screenshot.attach(hypothesis_id, path, caption)` | Chromium screenshot → card |
| `note.write(text)` | freeform scratchpad, also its memory |

The agent is told in its system prompt to externalise its thinking through these
tools. We do **not** parse hypotheses out of its chat text — it reports them.

**Scanning tools — the binaries, used freely:**
The agent has a normal shell and the upstream binaries on PATH. It runs them
directly, and **writes its own glue/scripts** (its own fuzzer, crawler,
role-diff, swagger/graphql probing) whenever it wants. We pre-build **no
wrappers** — that's the "opencode builds better tooling itself" principle.
- Scope is **not** enforced per tool call (the agent runs tools we didn't
  write). It's enforced at the **network egress** — see §8. That frees the agent
  to run anything while still making off-scope hosts physically unreachable.
- Output size is the agent's own concern; if a scan floods its context it will
  trim on its next step. We don't police it. (We may seed boxcutter's data
  assets — wordlist, payload set — so it starts from good inputs; §5.1.)

### 5.1 What we pre-build vs what opencode builds

| We put in the box | opencode builds itself |
| --- | --- |
| Upstream **binaries**: nuclei(+templates), subfinder, dnsx, httpx, katana, sqlmap, nmap, trufflehog | Fuzzing, injection detection, SPA crawl logic, role/authz diffing, swagger & graphql probing, endpoint extraction, archive pulls — all per-session, tailored |
| **chromium** (+ optional one-line `screenshot` helper) | The browser driving script (navigate/click/capture), unless we give it the helper |
| Runtimes: bun, python3, curl/jq/git | — |
| **Ported from boxcutter:** only the ~80-line scope logic (eTLD+1, wildcards), as input to the egress allowlist | — |
| *Optional data assets:* subdomain wordlist, payload set (files, no code) | — |

Nothing else from boxcutter is bundled — not the image, not the Python wrappers.

## 6. Data model

```
Session
  id, title, status(running|stopped|done|error|killed)
  config: { model, gateway{baseUrl,key?}, mcpServers[], goalKind(ctf|bugbounty),
            goalText, scope{entries[]}, context(vaultRef) }
  // scope.entries: each is a domain (= that domain + all subdomains/paths), host, url, or CIDR.
  // User-declared, strict, editable mid-session. No websearch (off-scope by definition).
  cost: { usd, tokensIn, tokensOut, steps }, createdAt, startedAt, endedAt

Hypothesis
  id, sessionId, title, rationale,
  status(proposed|testing|confirmed|refuted|abandoned),
  evidence[], createdAt, updatedAt

Finding
  id, sessionId, hypothesisId, severity(info|low|med|high|crit),
  detail, request, response, createdAt

Chain
  id, sessionId, hypothesisIds[], steps[], impact, createdAt

Screenshot
  id, sessionId, hypothesisId, path, caption, createdAt

Event   (the raw opencode stream, append-only, for replay + step log)
  id, sessionId, ts, type, payload, toolName?, costDelta?
```

Store: SQLite via Bun (`bun:sqlite`). The UI tails these tables live (SSE/WS).

## 7. Session lifecycle

1. **Configure** (UI form): model, gateway, MCP servers, scope hosts, goal
   kind + text, context (creds/cards/logins).
2. **Start**: generate workspace + `opencode.jsonc`, `sessions.create`,
   `sessions.prompt` with the seed (goal + scope + "use the recorder tools").
3. **Run**: stream events → persist → UI updates. Agent proposes/tests
   hypotheses, records findings/chains/screenshots, optimises its own actions.
4. **Guard**: scope gate refuses off-scope targets; spend is recorded and shown live.
5. **Stop**: user hits Stop → `AbortSignal` → session ends, child procs killed.

## 8. Guardrails (bound the agent, never steer it)

- **Scope is a rule you declare, and it's strict.** Whatever you put in scope is
  the rule; opencode stays strictly inside it and touches nothing outside. Entries
  are **domain-granular**: a domain in scope means that domain **and everything
  under it** (all subdomains and paths) — but only that. Specific hosts, URLs or
  CIDRs can narrow it. Scope + context + goal go into opencode's briefing and the
  agent treats the scope as the fence it keeps itself inside. **You can edit scope
  anytime, including mid-session, and the change applies to the running session.**
  Strictly on scope also means **no websearch** — the agent doesn't reach a search
  engine outside your scope; it researches from what's inside the fence.
- **Network backstop (optional, mode-driven).** An LLM occasionally wanders
  (a crawled third-party link, a CDN, a redirect to another domain), and this
  tool holds real scanners, so a wrong step scans an unauthorized host. A cheap
  egress firewall (resolve the allowlist — exact hosts + wildcard domains,
  eTLD+1 logic from boxcutter `core/scope.py` — permit those, drop the rest)
  sits *behind* the agent's rule as a seatbelt. It never constrains the agent
  inside scope. Default: **off for CTF** (single target, no collateral),
  **on for bug-bounty / real environments** (where a miss hits a real third
  party). Configurable per session.
- **Spend is visible, not capped.** There are no preset budget limits. opencode's
  per-session cost, tokens and step count are recorded after each step and shown
  live, so you watch what a run is spending and hit Stop when you've seen enough.
- **Kill switch.** Stop aborts the session and reaps child processes. (The
  container runs `tini` as PID 1 for reaping — inherited from boxcutter.)
- **Secrets.** Context creds/cards/logins live in a per-session **vault**;
  tools inject them by handle at exec time (e.g. agent says `--role alice`, we
  substitute the real cookie), so raw secrets stay out of the prompt where we
  can. Caveat stated plainly: anything the model must *reason about* can reach
  the gateway — use **test cards and throwaway creds**.

## 9. UI

- **Sessions list** — each with status, live cost, Stop. Several at once.
- **New session** — the config form (§7.1).
- **Session view / hypothesis board** — the core screen:
  - header: goal, scope chips, live cost meter, Stop.
  - board: hypothesis cards grouped by status; click to expand rationale,
    the commands/tools it ran, findings, screenshots.
  - chains panel: attack chains drawn across hypotheses.
  - raw step log: the opencode event stream, for when you want the detail.

## 10. Container

One image: Bun runtime + operator (orchestrator + built UI) + opencode +
**upstream binaries installed directly** (nuclei & templates, httpx, katana,
subfinder, dnsx, sqlmap, trufflehog, nmap) + Chromium + python3. Not boxcutter's
image. `tini` as PID 1 (reaps the agent's child processes). Volume for the store
and per-session workspaces. Per-session egress firewall enforces scope (§8).

## 11. First slice (prove the loop before the full UI)

1. Container: Bun + opencode + upstream binaries (nuclei, subfinder, dnsx, httpx, sqlmap) + Chromium + python3.
2. Orchestrator: start **one** session, seed goal+scope+context, stream events → SQLite; egress firewall set to the scope.
3. opencode plugin: the **recorder tools** only (hypothesis/finding/chain/screenshot). No scanning wrappers — the agent runs the binaries and writes its own glue.
4. One UI page: the hypothesis board (live), cost meter, Stop.
5. Target: a local **OWASP Juice Shop** container — never a real third-party site — to prove it end to end.

Success = it watches Juice Shop, proposes a hypothesis (e.g. IDOR on
`/api/orders`), flips it to `testing` then `confirmed` with a screenshot, and
the cost ticks up — all visible live, stoppable.

## 12. Open questions

- Seed boxcutter's **data assets** (subdomain wordlist, payload set) as plain files, or let the agent generate its own? (Leaning: seed them — zero code, better inputs.)
- LLM gateway: which providers/base-URLs first? (OpenAI-compatible gateway assumed.)
- Egress firewall mechanism (when on, for real targets): iptables in-container vs a scoped forward-proxy. Must refresh when scope is edited mid-session. (Leaning: iptables + resolved allowlist.)

Resolved: **websearch off** (strictly on-scope). Scope is user-declared, domain-granular, strict, editable mid-session.
- Store: SQLite now; Postgres later for multi-user?
- Vault: encrypt at rest, or rely on container isolation for the first slice?
- Name.
