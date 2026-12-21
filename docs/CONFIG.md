# Configuration

Everything you can set, in one place. Three layers:

1. **Environment** — the login password, where the server stores data, and a fallback
   model key. Set once on the container.
2. **Per session** — the target, the model, the context, and any extra tools. Set in
   the New session form (or the API) each time you start a run.
3. **Profiles** — save a provider endpoint + key + model once, verified, then pick it
   when you start a session so you don't retype it.

API keys are the only secrets. A key is stored server-side — in a profile (encrypted
at rest is on you; it lives in the SQLite DB) or in the environment — and is **never
sent to the browser**: the API only ever reports whether a key is set, not its value.

---

## Environment variables

| Variable | Default | What it does |
|---|---|---|
| `OPERATOR_USER` | `admin` | Username of the first admin, seeded only when the database has no accounts yet. Ignored after that — manage accounts under Users. |
| `OPERATOR_PASSWORD` | `admin` | Password for that seeded first admin. While the seeded admin still has the default, a warning is printed at startup — change it under Users, or set your own before the first run. See [Authentication](#authentication). |
| `PORT` | `8080` | Port the web UI and API listen on. |
| `OPERATOR_DB` | `./operator.db` | SQLite file. Everything — sessions, hypotheses, findings, endpoints, events — lives here. In the container it's `/data/operator.db`. |
| `OPERATOR_WORK` | `/tmp/operator` | Parent folder for per-session working directories (one per run, where the agent's `opencode.jsonc` is written). In the container it's `/data/work`. |
| `OPERATOR_PROVIDER_KEY` | — | Fallback API key, used when a session has no profile or its profile has no key. |
| `OPERATOR_KEY_<sessionId>` | — | Overrides the fallback for one session. Useful if different runs use different accounts. |
| `DATA_DIR` | `/data` | Base data dir in the container (logs are written under it). |
| `CHROMIUM_PATH` | `/usr/bin/chromium-browser` | Where the agent's headless Chromium lives (set in the image). |
| `OPERATOR_HTTP_PROXY` | — | Proxy for the evidence requests operator sends itself (e.g. `http://user:pass@proxy:3128`, or a Burp listener to watch them). Without it the usual `HTTPS_PROXY` / `HTTP_PROXY` and `NO_PROXY` apply. The proxy is used with `CONNECT`, so the target gets exactly the stored request. |

The logs for a session are written next to the database, at
`<dir of OPERATOR_DB>/logs/<sessionId>.jsonl`, and are downloadable from the
Activity tab.

```bash
docker run -d -p 8080:8080 \
  -e OPERATOR_PASSWORD=choose-a-strong-one \
  -e OPERATOR_PROVIDER_KEY=sk-... \
  -v operator-data:/data \
  ghcr.io/zzzteph/operator:latest
```

### DNS

The container uses Docker's resolver, which forwards to whatever your host uses. That is often
a home router, and mass resolution by the scanners (`dnsx` over a few thousand subdomains,
`nuclei` at high concurrency) can overwhelm it. The symptom is `EAI_AGAIN` / "can't reach" errors
for the model's API host in the feed as model retries, because the model lookups fail too.
Point the container at a public resolver:

```bash
docker run ... --dns 1.1.1.1 --dns 8.8.8.8 ghcr.io/zzzteph/operator:latest
```

In Compose that's `dns: [1.1.1.1, 8.8.8.8]` on the service. If targets only resolve on an
internal DNS server, list that one instead.

---

## Authentication

operator drives real scanners at real targets, so the UI sits behind a login.

Accounts live in the database, each with a **role**:

- **admin** — everything a user can do, plus manage accounts under **Users**: create people
  (admin or user), reset a password, change a role, delete.
- **user** — run and view sessions and profiles, and change their own password under
  **Account**. A user can't see or touch other accounts.

The very first admin is seeded from the environment, and only the first time the database
has no users:

| Variable | Default | |
| --- | --- | --- |
| `OPERATOR_USER` | `admin` | Username of the seeded first admin. |
| `OPERATOR_PASSWORD` | `admin` | Its password. While the seeded admin still has the default `admin`, a warning prints at every startup. |

```
┌─ operator login ───────────────────────────────────────────
│  user: admin   password: admin (the default)
│  WARNING: anyone who can reach this port can log in.
│  Change it under Users in the UI, or set OPERATOR_PASSWORD
│  before the first run, before exposing it beyond localhost.
└────────────────────────────────────────────────────────────
```

After that first run, `OPERATOR_USER` / `OPERATOR_PASSWORD` are ignored — accounts are
managed in the UI. Change the default password straight away (Account → Change your
password, or Users → Reset password for someone else).

Passwords are stored as argon2id hashes (`Bun.password`); the hash never leaves the server,
and no endpoint returns it. The UI holds your model API keys and starts real scans, so don't
leave the default password on anything but localhost.

The session is a cookie-held token bound to the account, kept in memory — restart the server
and everyone re-logs in. Deleting an account or changing its role takes effect on that
account's next request. There's no Secure flag, so run it behind HTTPS (or on localhost) if
it's reachable from anywhere you don't trust.

---

## Per-session configuration

Set when you create a session. Stored as non-secret JSON on the session row.

| Field | Example | Notes |
|---|---|---|
| **Title** | `acme external` | Free text, for your own reference. |
| **Goal** | `Find and chain vulns on the in-scope apps.` | Goes into the agent's briefing verbatim. |
| **Scope** | one entry per line | The assets the agent may touch: hosts, `*.` wildcards, IPs, CIDRs, URLs. Its hard boundary — see below. |
| **Context** | creds, test cards, logins, notes | Optional. Handed to the agent in its briefing so it can reach deeper (authenticated flows, payment paths). Use throwaway/test credentials. |
| **Profile** | a saved profile | Supplies the endpoint, model, key and MCP servers, read again at every start. Pick one, or fill the model fields by hand (then there are no extra MCP servers). |
| **Model endpoint** | `https://api.deepseek.com/v1` | Any OpenAI-compatible base URL. Blank means the profile's. Set it only to pin this session to another endpoint. |
| **Model id** | `deepseek-flash` | The model name that endpoint serves. |

### Scope

One entry per line. Each is read as one of four kinds:

| You write | It covers | It does not cover |
| --- | --- | --- |
| `example.com` or `10.0.0.5` | that exact host, any path or port | `api.example.com`, `notexample.com` |
| `*.example.com` | every subdomain, any depth: `api.example.com`, `a.b.example.com` | `example.com` itself, `example.com.evil.com` |
| `10.0.0.0/24` | every address in the range | anything outside it |
| `https://app.example.com/area` | the URL's host, `app.example.com` | other hosts under `example.com` |

Want a domain and all its subdomains? Write both lines, `example.com` and `*.example.com`.
A host the agent turns up by itself (DNS, certificates, crawling) is not in scope unless a
line covers it — but a `*.example.com` line *does* cover its subdomains, so anything the
agent discovers under it is in scope to test. A wildcard must sit at the start and cover
more than a bare suffix, so `*.com` and `a.*.example.com` are refused, and the form tells
you which lines it refused.

A `*.` wildcard or a CIDR with no concrete host alongside it means the agent has to find
the live targets before it can test anything. The briefing makes that explicit: enumerate
first (subdomains for a wildcard, a host sweep for a CIDR), then treat every live host it
finds as a full web target and test it as deeply as one you'd named — crawl it for URLs
and endpoints, map the app, test its inputs. Enumeration and DNS/takeover issues are the
start, not the whole job; with explicit hosts it skips discovery and goes straight to that
testing. Give the run more than one host and it splits them across subagents for depth.

Scope is the agent's primary rule: the briefing tells it to touch nothing outside the
list. You can edit scope mid-run from the session overview. The agent is told to re-read
it (with its `operator_scope_get` tool) before it touches a host it hasn't touched yet,
so the edit reaches it at the next new host. This is an instruction, not a network
block; no egress firewall is built yet.

Sessions created before 0.1.1 read a plain domain as "the domain and all its
subdomains". On upgrade those entries become exact hosts; add a `*.` line where you
still want the subdomains.

### Spend and stopping

There are no preset budget caps. Each session shows, live, what it has spent — cost,
tokens and steps — in its header. Tokens count every model call, sub-agents included;
the dollar figure is those tokens at the profile's price (see Profiles below). You watch that and press **Stop** when you've seen
enough; Stop ends the run immediately. (You keep the cost in view and decide, rather
than guessing a cap up front.)

A run ends on its own when the agent replies `DONE` (the briefing asks for that once the
scope is covered). Ending a turn with a progress report doesn't count: operator tells the
agent to carry on, and the run ends if it stops again without doing any work in between. While
background jobs the agent started are still running (a long scan, a sub-agent), the run
stays open and the session page shows what it's waiting for; the agent picks up again when
they finish. Stop cancels them.

### Deleting a session

**Delete** in the session header removes the session and everything recorded for it
(hypotheses, findings, paths, screenshots, endpoints, events), its JSONL log, and its
working directory under `OPERATOR_WORK`. A running session is stopped first. Screenshots
saved outside the working directory are left where they are. There is no undo; use
**Export (.json)** on the Activity tab first if you want a copy.

### The model key

The key comes from the session's **profile**, read when the run starts — it's stored
server-side when you save the profile (verified against the live endpoint first), and
it isn't copied anywhere. With no profile, operator falls back to
`OPERATOR_KEY_<sessionId>` or `OPERATOR_PROVIDER_KEY`. Either way the key is used server-side only and never sent
to the browser. Right before a run starts, the key/endpoint/model are tested once more,
so a revoked key fails fast with a clear message instead of a cryptic mid-run error.

---

## Profiles

A profile is a saved **provider type + endpoint URL + API key + model**, plus any
**MCP servers** — in other words, the agent engine's setup. Set one up on the Profiles
page and pick it on New session. The session stores only which profile it's on, and
reads the endpoint, model, key and MCP servers from it every time it starts.

- **Provider** picks a preset (DeepSeek; Qwen, GLM and Kimi each in a China and an
  international flavour; Amazon Bedrock for the Claude models; a LiteLLM proxy; or
  OpenAI-compatible custom). It fills in the endpoint URL and a default model, and shows
  the provider's current models as suggestions, each with a short note. The suggestions
  are as of December 2026; the profile form shows them, and **List models** queries your
  endpoint for the list it can use right now. Bedrock suggests the Claude
  inference-profile IDs (`global.*` is cheapest; `us./eu./apac.*` are regional, ~10% more);
  LiteLLM has no built-in list, since its models are your own `model_name` aliases — type
  them or use List models.
- **List models** asks the endpoint (`GET /models`, sent from the server with the key
  you typed or the stored one) which models this key can use today. They fill the Model
  field's dropdown, and any suggestion the endpoint doesn't offer is crossed out. Use
  it whenever a model name stops working; providers retire names often.
- **API key** is verified against the live endpoint when you save — a bad key is
  refused, so a saved profile is a working one. The saved profile shows **key set** and
  **✓ verified**; **Test** re-checks the stored key any time.
- The key lives in a server-side secrets table, keyed to the profile — the profile list
  reports only `has_key`, never the value.
- **Price** is what the model costs in USD per 1M tokens: input, output and cached input.
  Provider APIs return token counts but no dollar figure, so this is what turns a run's
  tokens into the spend you see. Leave it empty for any model the presets list: operator
  uses that model's list price for the endpoint (the form shows which). The list is in
  `src/prices.ts`, checked against the providers' price pages in December 2026:
  - DeepSeek at its peak rate (off-peak hours cost half, so real spend can be lower);
  - Qwen at the first input tier (up to 256K tokens);
  - the China endpoints (DashScope, BigModel, Moonshot China) bill in yuan, converted at
    6.7 ¥ per $, so their dollar figures are close rather than exact;
  - Bedrock at its global cross-region rate (geographic `us./eu./apac.*` profiles cost
    about 10% more), reached under any `bedrock-runtime.{region}.amazonaws.com` host.

  Type a price to override it: a negotiated rate, a model operator doesn't know, or a
  provider that changed its prices. Without either, the session shows tokens with "no price
  set" instead of a dollar amount. Cached input defaults to the input price when blank. A
  session that pins its own model uses that model's list price, not the profile's.
- **Edit** loads a saved profile back into the form. Leave the key blank to keep the
  stored one; a changed key, endpoint or model has to pass verification again before
  it's saved. Every session on the profile uses the edited version from its next start.
- A session can pin its own endpoint or model (New session, "A different endpoint or
  model for this session"). A pinned value wins over the profile and stays put when you
  edit the profile; the Run configuration card marks it "set on this session".
- **Deleting** a profile warns you how many sessions run on it. Those sessions can't
  start until you give them another profile: Run configuration → Profile → Change.

Good for the models you reach for often, e.g. one profile per provider:

- `DeepSeek · flash` → DeepSeek, `deepseek-flash` (cheap, fast; a good default for long runs)
- `DeepSeek · pro` → DeepSeek, `deepseek-v4-pro` (when flash stalls on chaining)
- `Qwen · max` → Qwen · DashScope, `qwen-max`

---

## Custom MCP servers

MCP servers are set on a profile, not per session: every session on the profile gets
them. Two kinds:

- **local** — a command operator runs and talks to over stdio, e.g.
  `bunx some-mcp-server --flag`.
- **remote** — an MCP endpoint URL, e.g. `https://mcp.example.com/sse`.

Each server is a **name** and one **value** (the command, or the URL). They're merged
into the session's generated `opencode.jsonc` alongside operator's own recorder
server. The name `operator` is reserved for the recorder and can't be overridden. The
agent is told in its briefing which extra servers are attached, so it knows to use
them. A session reads its profile's list each time it starts, so to add or drop a server,
edit the profile and restart the session. The session's **Run configuration** card
shows which servers it runs with.

---

## What operator generates per run

For each session, operator writes an `opencode.jsonc` into that session's working
directory. You don't edit it — it's built from the config above:

- an **OpenAI-compatible provider** pointed at your endpoint, with the key injected
  server-side from the session's profile (or the environment fallback);
- the **recorder MCP** (how the agent's hypotheses, findings, chains, endpoints and
  screenshots get into the database), plus the **profile's MCP servers**;
- **permissions**: everything is allowed — a run is authorized and unattended, and the
  agent has a full shell anyway, so there are no approval prompts to stall it. The two
  exceptions: `question` is denied (nobody is there to answer, so the tool fails fast
  instead of hanging), and `subagent` is gated so operator can cap the swarm at four
  running at once. Scope is kept by the agent's instructions, not a network block.

---

## Versioning

The version lives in `VERSION` (and mirrored into `src/version.ts`). It moves one step
at a time, single digits only: `0.0.1 → 0.0.9 → 0.1.0 → … → 0.9.9 → 1.0.0`. Run
`bun run bump` before a push; CI refuses a push to `main` that didn't bump it. Each
push to `main` builds the image for **amd64 and arm64** on native runners and
publishes `ghcr.io/zzzteph/operator:<version>` and `:latest`.
