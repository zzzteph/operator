# operator — autonomous pentest operator (design)

> Status: implemented. This is the design the shipped code follows; it explains the
> shape and the reasoning, not every function. Stack: **TypeScript / Bun**.

## 1. What it is

A web tool that runs an AI model as an autonomous, fully-authorized pentester. You
give it a **scope** (the assets it may touch), **context** (creds, test cards, logins,
notes), and a **goal** in plain words. There is one kind of session: a bug bounty, a
client test and a CTF differ only in what you put in scope. The model decides everything else —
what to probe, how to chain, how to optimise its actions — with a normal shell and a
set of upstream scanners as its hands. You watch it work in one **session workspace**:
every attack idea is a hypothesis with a status, a confidence score, its reasoning
and evidence, next to the findings it proved, the screenshots it took, and the attack
paths it built. You
can stop it, run several sessions at once, and see what each one costs.

That running record is the product. It is the agent's own working memory,
externalised so a human can read it live.

## 2. Goals / non-goals

**Goals**
- The model owns all pentest strategy. We never script the attack.
- Live visibility: hypotheses, findings, chains, screenshots, cost — all updating in real time.
- Multiple concurrent sessions, each independently configurable and stoppable.
- Per-session config: model, LLM gateway, scope, context, goal. MCP servers come from
  the profile (the engine setup), not from the session.

**Non-goals**
- Not a workflow engine. No wired step graphs; the order of work emerges from the model.
- Not a scanner. The scanners are hands the model reaches for — the intelligence is the model.
- No built-in "methodology." The method emerges from the model.

## 3. Architecture — three boxes, one job each

```
┌─────────────────────────────────────────────────────────────┐
│  operator  (this product — TypeScript / Bun)                 │
│  • web UI (session config, workspace tabs, cost, stop)       │
│  • orchestrator: drives the agent engine via its SDK         │
│  • recorder MCP: hypotheses, findings, chains, scope_get     │
│  • store: sessions, hypotheses, findings, chains, events     │
└───────────────┬───────────────────────────┬─────────────────┘
                │ in-process SDK             │ bundled binaries
        ┌───────▼────────┐          ┌────────▼─────────┐
        │  agent engine  │          │  hands (in-box)  │
        │   THE BRAIN    │  uses →  │ • upstream bins  │
        │ decides/chains/│          │ • headless browser│
        │ optimises      │          │ • tools it writes│
        └────────────────┘          └──────────────────┘
```

- **operator** owns only the dumb guardrails (the scope it hands the agent, the kill switch) and the
  observability — including the live spend meter. Inside the fence, the agent is free.
- **The agent engine** owns what to test, in what order, how to chain, when to drop
  a dead lead. This is the intelligence. It also **writes its own tooling** for
  anything mechanical, so we pre-build as little as possible.
- **The hands** are the upstream scanner binaries, installed directly into the image,
  plus a headless Chromium. No docker-in-docker, no callback server.

The engine is driven in-process through its SDK (§4). We use it as a library;
operator is the pentest product around it.

## 4. Driving the engine

The engine's SDK (`@opencode/sdk`) hosts the server **in-process** — no HTTP hop. The
orchestrator uses:

- `OpenCode.create({ plugins: [...] })` — one host, our plugins registered.
- `sessions.create({ location: { directory } })` — one scoped workspace per session.
- `sessions.prompt({ sessionID, text })` — seed the goal/scope/context.
- `events.subscribe()` — `AsyncIterable` event stream → we persist every step.
- `AbortSignal` on requests — the real **Stop** button; aborting ends the session.
- the engine tracks **token usage + cost per session** → the spend meter is a read.

Per-session config is a generated `opencode.jsonc` in that session's workspace:
`model`, `mcp.servers`, `permissions`, `agents` (the V2 config shape —
`mcp.servers`, `permissions`, `shell`/`subagent`, not the old V1 names).

## 5. The agent's tools

All exposed as **plugin tools** (`Plugin.define`, a server plugin adds tools).

**Recorder tools — the record (the whole point):**
| Tool | Effect |
| --- | --- |
| `hypothesis.create(title, rationale)` | new hypothesis, status `proposed`, returns id |
| `hypothesis.update(id, status, evidence, confidence)` | `proposed`→`testing`→`confirmed`/`refuted`/`abandoned`, with a 0–100 confidence |
| `http_request(url, method, headers, body \| raw)` | operator sends it itself (in scope only) and stores the exact request and response as an exchange; returns its id and the response |
| `finding.record(hypothesis_id, severity, detail, exchange_ids, impact, reproduce \| command, output)` | confirmed finding; refused unless it cites exchanges, or for non-HTTP gives a command and its verbatim output |
| `chain.record(hypothesis_ids[], steps, impact)` | an attack chain across hypotheses |
| `screenshot.attach(hypothesis_id, path, caption)` | Chromium screenshot → Evidence tab + its hypothesis |
| `note.write(text)` | freeform scratchpad, also its memory |

The agent is told in its system prompt to externalise its thinking through these
tools. We do **not** parse hypotheses out of its chat text — it reports them. The
recorder server name `operator` is reserved so a session's own MCP config can't
shadow it.

**Scanning tools — the binaries, used freely:**
The agent has a normal shell and the upstream binaries on PATH. It runs them
directly, and **writes its own glue/scripts** (its own fuzzer, crawler, role-diff,
swagger/graphql probing) whenever it wants. We pre-build **no wrappers** — the
model builds better, task-specific tooling itself.
- Scope is **not** enforced per tool call (the agent runs tools we didn't write).
  It is held by the briefing and the `operator_scope_get` tool. A network-egress
  backstop is designed but not built — see §8.
- Output size is the agent's own concern; if a scan floods its context it will trim
  on its next step. We don't police it. (We seed a subdomain wordlist and a payload
  set as plain data files so it starts from good inputs.)

### 5.1 What we pre-build vs what the model builds

| We put in the box | the model builds itself |
| --- | --- |
| Upstream **binaries**: nuclei(+templates), subfinder, dnsx, httpx, katana, sqlmap, nmap, trufflehog | Fuzzing, injection detection, SPA crawl logic, role/authz diffing, swagger & graphql probing, endpoint extraction, archive pulls — all per-session, tailored |
| **chromium** (+ a one-line `screenshot` helper) | The browser driving script (navigate/click/capture), unless it uses the helper |
| Runtimes: bun, python3, curl/jq/git | — |
| A small **scope module** (`src/scope.ts`: exact hosts, `*.` wildcards, CIDRs, URLs) that parses and checks what you type | — |
| **Data assets:** subdomain wordlist, payload set (files, no code) | — |

Everything mechanical beyond that, the model writes for the task in front of it.

## 6. Data model

```
Session
  id, title, status(configuring|running|stopped|done|error)
  config: { profileId, model?, gateway{baseUrl?}, goalText, scope{entries[]}, context(vaultRef) }
  // The profile is resolved at each start: endpoint, model, key and MCP servers are the
  // profile's as it is then. model/baseUrl on the session are pins that win over it
  // (or, with no profile, the whole setup; the key then comes from the environment).
  // scope.entries: host (exact), wildcard (*.domain = its subdomains, not the domain), url
  // (its host), or CIDR. User-declared, strict, editable mid-session (the agent re-reads it
  // with operator_scope_get).  Permissions allow every tool (authorized, unattended run);
  // only question is denied and subagent is gated to a live cap (MAX_SUBAGENTS).
  cost: { usd, tokensIn, tokensOut, steps }, createdAt, startedAt, endedAt

Hypothesis
  id, sessionId, title, rationale,
  status(proposed|testing|confirmed|refuted|abandoned),
  confidence(0–100), evidence[], createdAt, updatedAt

Finding
  id, sessionId, hypothesisId, severity(info|low|med|high|crit),
  detail, request, response, createdAt

Chain
  id, sessionId, hypothesisIds[], steps[], impact, createdAt

Screenshot
  id, sessionId, hypothesisId, path, caption, createdAt

Event   (the raw engine stream, append-only, for replay + step log)
  id, sessionId, ts, type, payload, toolName?, costDelta?

Profile (the engine setup, chosen when starting a session)
  id, name, model, baseUrl, mcpServers[]
```

Store: SQLite via Bun (`bun:sqlite`, WAL). Every list the UI shows is filtered,
sorted and paged **server-side** with a total count, so the browser never holds more
than one page — a session with ten thousand endpoints stays as quick as one with ten.

## 7. Session lifecycle

1. **Configure** (UI form): profile (model, gateway, key, MCP servers), scope, goal,
   context (creds/cards/logins). A session may pin its own model or endpoint.
2. **Start**: read the profile as it is now, generate workspace + `opencode.jsonc`, `sessions.create`,
   `sessions.prompt` with the seed (goal + scope + "use the recorder tools").
3. **Run**: stream events → persist → UI updates. Agent proposes/tests hypotheses,
   records findings/chains/screenshots, optimises its own actions.
4. **Guard**: the briefing fences the agent to the scope, and it re-reads scope before
   each new host; spend is recorded and shown live.
5. **Stop**: user hits Stop → `AbortSignal` → session ends, child procs killed.

## 8. Guardrails (bound the agent, never steer it)

- **Scope is a rule you declare, and it's strict.** Whatever you put in scope is the
  rule; the agent stays strictly inside it and touches nothing outside. A plain domain
  is **that exact host**; `*.example.com` is **its subdomains** (not the domain itself);
  IPs, CIDRs and URLs mean what they say. A host the agent discovers is out unless a
  line covers it. Scope + context + goal go into the agent's briefing and it treats the
  scope as the fence it keeps itself inside. **You can edit scope mid-session:** the
  briefing tells the agent to call `operator_scope_get` before each new host, so it
  picks the edit up there. Scope is held by the agent's instructions, not by a network
  block (see below).

- **Permissions — allow everything.** A run is authorized and unattended, and the agent
  has a full shell either way, so operator sets opencode's permissions to allow every tool
  rather than prompt (nobody is there to answer). Two exceptions: `question` is denied, so
  the ask tool fails fast instead of hanging the run; `subagent` is left on *ask* so
  operator can gate it. **Subagents are capped** at `MAX_SUBAGENTS` (4) running at once:
  operator approves a spawn while under the cap, refuses it over, and briefs each new worker
  with the scope and recording rules, since a child never sees the main briefing. A running
  worker counts as background work that keeps the run open.
- **Network backstop — not built.** Today scope is held by the agent's instructions
  alone, and the scope list is the operator's responsibility. If it is ever added: an LLM occasionally wanders (a crawled
  third-party link, a CDN, a redirect to another domain), and this tool holds real
  scanners, so a wrong step scans an unauthorized host. A cheap egress firewall
  (resolve the allowlist — exact hosts and `*.` wildcard domains from the scope
  module — permit those, drop the rest) sits *behind* the agent's rule as a seatbelt.
  It never constrains the agent inside scope. One behaviour for every session; there
  are no session types to key it off.
- **Spend is visible, not capped.** There are no preset budget limits. The engine's
  per-session cost, tokens and step count are recorded after each step and shown live,
  so you watch what a run is spending and hit Stop when you've seen enough.
- **Kill switch.** Stop aborts the session and reaps child processes. (The container
  runs `tini` as PID 1 for reaping.)
- **Login in front.** A login gates the whole UI and API — the tool drives real scanners,
  so it should never be open on a shared network. Accounts live in the DB with a role
  (`admin` or `user`); passwords are argon2id hashes (`Bun.password`) that never leave the
  server. The first admin is seeded from the environment (user + password, both `admin` by
  default, with a startup warning while the default is in use) only when there are no
  accounts yet; afterwards an admin manages accounts in the UI and a user can change only
  its own password. The session is an in-memory token in an HttpOnly cookie, bound to the
  account.
- **Secrets.** *Today the session context is passed to the agent as plain text in its
  briefing; the vault below is not built yet.* Planned: context creds/cards/logins live in a per-session **vault**; tools inject
  them by handle at exec time (e.g. the agent says `--role alice`, we substitute the
  real cookie), so raw secrets stay out of the prompt where we can. Caveat stated
  plainly: anything the model must *reason about* can reach the gateway — use **test
  cards and throwaway creds**. The model **API key** is stored server-side only — in a
  profile's secret row (keyed to the profile) or the environment — and is verified
  against the live endpoint before use; it is **never serialized to the browser** (the
  API reports only whether a key is set), and a profile proves its key works before it
  is saved.

## 9. UI

One forced dark theme (no half-following the OS), with every surface drawn from one
palette so nothing comes out light-on-light. An app shell: a sidebar (Sessions, New
session, Profiles, the signed-in user) and one page beside it. On a phone the sidebar
becomes a top bar and wide tables turn into stacked rows. Nothing uses a modal or a
browser dialog: details expand in place, edits and confirmations happen inline.

- **Login** — a sign-in gates everything; the SPA shows it whenever the API answers 401.
  Accounts have roles: admins get a **Users** page (create/edit/delete, reset passwords,
  change roles); everyone gets an **Account** page to change their own password.
- **Sessions** — totals across all runs (running now, findings by severity, confirmed
  hypotheses, spend), then one table: status, per-severity counts, confirmed/raised,
  spend, created. Filter by status, search, sort any column.
- **New session** — three short steps: model (profile, with an optional endpoint/model
  override, and the MCP servers it brings), target (title, goal, scope), context.
- **Profiles** — saved provider + endpoint + key + model + MCP servers, each verified against the live
  endpoint on save (shows key set / verified); re-test or delete inline.
- **Session workspace** — header with status, model, scope size, Start/Stop; a KPI row
  (live spend and tokens, steps, findings, confirmed hypotheses, attack paths, endpoints);
  then tabs:
  - **Overview** — findings by severity (click a band to filter), top findings, the
    hypothesis pipeline, attack paths, a live activity feed, scope (edited inline) and
    the run configuration.
  - **Findings** — server-paged table; a row expands to the detail, impact, steps to
    reproduce, the linked hypothesis, and each captured exchange (raw request and response
    side by side, timing, a copyable curl/nc command to send it again). Evidence the agent
    pasted itself is labelled as such.
  - **Hypotheses** — one list, status-filtered, searchable, sortable (confidence by
    default); a row expands to the rationale, the evidence lines and its screenshots.
  - **Attack paths** — each chain as a numbered stepper that ends in the impact, with
    the hypotheses it builds on named.
  - **Endpoints** — the discovered surface, filtered by kind, server-paged.
  - **Evidence** — the screenshots the agent attached; click to view full width.
  - **Activity** — the event stream as readable lines, live, newest first; the full
    transcript and a JSON export download from here.

The live stream pushes a tick whenever status, spend, steps, counts or the latest event
change; the open tab refetches only its own page. Long titles, URLs and evidence clamp,
wrap or scroll inside their box rather than breaking the layout.

## 10. Container

One image: Bun runtime + operator (orchestrator + UI) + the agent engine + **upstream
binaries installed directly** (nuclei & templates, httpx, katana, subfinder, dnsx,
sqlmap, trufflehog, nmap) + Chromium + python3. `tini` as PID 1 (reaps the agent's
child processes). A volume holds the store and per-session workspaces. The optional
per-session egress firewall is designed but not built (§8). Published to GHCR as a multi-arch
manifest (amd64 + arm64), each architecture built on its own native runner.

## 11. UI vocabulary note

An earlier draft grouped hypotheses into status columns (a kanban "board"). The
shipped UI is a single sorted **list** instead: it scales to thousands of
rows with server-side paging, sorts by confidence out of the box, and keeps a
hypothesis and its evidence together in one place when you expand it. "Board" survives
only as a loose word for the screen, not a column layout.

## 12. Open questions

- LLM gateway: any OpenAI-compatible base URL works today; which providers to document
  first. (Leaning: the Chinese endpoints — DeepSeek, Qwen, GLM, Kimi — plus anything
  OpenAI-compatible.)
- Egress firewall mechanism (when on, for real targets): iptables in-container vs a
  scoped forward-proxy. Must refresh when scope is edited mid-session. (Leaning:
  iptables + resolved allowlist.)
- Store: SQLite now; Postgres later for multi-user?
- Vault: encrypt at rest, or rely on container isolation for the first cut?

Resolved: **permissions allow everything** (authorized, unattended; the agent has a
shell regardless), except `question` (denied) and `subagent` (gated to a cap of 4); scope is user-declared and strict
(a plain domain is that host, `*.domain` its subdomains) and editable mid-session; hypotheses are one sorted list, not
a kanban board; spend is shown live with no preset caps; the name is **operator**.
