# Configuration

Everything you can set, in one place. Three layers:

1. **Environment** — where the server stores data and finds the model key. Set once
   on the container.
2. **Per session** — the target, the model, the budget, and any extra tools. Set in
   the New session form (or the API) each time you start a run.
3. **Profiles** — save a model + budget + tools once, pick it when you start a
   session so you don't retype it.

The model API key is the only secret, and it never lives in the database or reaches
the browser. It stays in the environment.

---

## Environment variables

| Variable | Default | What it does |
|---|---|---|
| `PORT` | `8080` | Port the web UI and API listen on. |
| `OPERATOR_DB` | `./operator.db` | SQLite file. Everything — sessions, hypotheses, findings, endpoints, events — lives here. In the container it's `/data/operator.db`. |
| `OPERATOR_WORK` | `/tmp/operator` | Parent folder for per-session working directories (one per run, where the agent's `opencode.jsonc` is written). In the container it's `/data/work`. |
| `OPERATOR_PROVIDER_KEY` | — | API key for the model provider. Used for every session unless a per-session key is set. |
| `OPERATOR_KEY_<sessionId>` | — | Overrides `OPERATOR_PROVIDER_KEY` for one session. Useful if different runs use different accounts. |
| `DATA_DIR` | `/data` | Base data dir in the container (logs are written under it). |
| `CHROMIUM_PATH` | `/usr/bin/chromium-browser` | Where the agent's headless Chromium lives (set in the image). |

The logs for a session are written next to the database, at
`<dir of OPERATOR_DB>/logs/<sessionId>.jsonl`, and are downloadable from the
Activity tab.

```bash
docker run -d -p 8080:8080 \
  -e OPERATOR_PROVIDER_KEY=sk-... \
  -v operator-data:/data \
  ghcr.io/zzzteph/operator:latest
```

---

## Per-session configuration

Set when you create a session. Stored as non-secret JSON on the session row.

| Field | Example | Notes |
|---|---|---|
| **Title** | `acme bug bounty` | Free text, for your own reference. |
| **Goal** | `Find and chain vulns on the in-scope apps.` | Goes into the agent's briefing verbatim. |
| **Type** | `bugbounty` or `ctf` | `ctf` turns the optional network backstop off by default. |
| **Scope** | one entry per line | The agent's hard boundary — see below. |
| **Model endpoint** | `https://api.deepseek.com/v1` | Any OpenAI-compatible base URL. |
| **Model id** | `deepseek-chat` | The model name that endpoint serves. |
| **Max $** | `5` | Stop the run when cost reaches this. |
| **Max steps** | `200` | Stop the run after this many tool steps. |
| **MCP servers** | optional | Extra tools for this run — see below. |

### Scope

One entry per line. Each is read as one of four kinds:

- **domain** (`example.com`) — covers that domain **and every subdomain and path under
  it**. `example.com` includes `api.example.com` and `example.com/admin`, but not
  `notexample.com` or `example.com.evil.com`.
- **host** (`10.0.0.5`) — that exact host only.
- **url** (`https://app.example.com/area`) — that URL and paths beneath it.
- **cidr** (`10.0.0.0/24`) — any address in the range.

Scope is the agent's primary rule: the briefing tells it to touch nothing outside the
list. You can edit scope mid-run from the session header — it takes effect for the
agent's next decisions.

### Budget

`Max $` and `Max steps` are hard caps. The orchestrator also understands a
`maxTokens` cap over the API. When any cap is hit the run stops itself and the session
is marked stopped.

### The model key

You never type it in the UI. Set `OPERATOR_PROVIDER_KEY` on the container (or
`OPERATOR_KEY_<sessionId>` for one run). The form only takes the endpoint and model id.

---

## Profiles

A profile is a saved **model endpoint + model id + type + budget + MCP servers**. Set
one up on the Profiles page; then on New session you pick it and every field fills in
(still editable). Nothing secret is stored — just the shape of the run.

Good for the models you reach for often, e.g. one profile per provider:

- `DeepSeek · cheap` → `https://api.deepseek.com/v1`, `deepseek-chat`, $5 / 200 steps
- `Qwen · deep` → `https://dashscope.aliyun.com/compatible-mode/v1`, `qwen-max`, $20 / 600 steps

---

## Custom MCP servers

You can give the agent more tools for a run by attaching MCP servers — on the New
session form, or saved into a profile. Two kinds:

- **local** — a command operator runs and talks to over stdio, e.g.
  `bunx some-mcp-server --flag`.
- **remote** — an MCP endpoint URL, e.g. `https://mcp.example.com/sse`.

Each server is a **name** and one **value** (the command, or the URL). They're merged
into the session's generated `opencode.jsonc` alongside operator's own recorder
server. The name `operator` is reserved for the recorder and can't be overridden. The
agent is told in its briefing which extra servers are attached, so it knows to use
them. Attached servers show as `⚙ name` chips in the session header.

---

## What operator generates per run

For each session, operator writes an `opencode.jsonc` into that session's working
directory. You don't edit it — it's built from the config above:

- an **OpenAI-compatible provider** pointed at your endpoint, with the key injected
  from the environment;
- the **recorder MCP** (how the agent's hypotheses, findings, chains, endpoints and
  screenshots get into the database), plus any **MCP servers you attached**;
- **permissions**: the shell is allowed; **web search is denied** — a run is meant to
  stay inside its scope, not wander the internet.

---

## Versioning

The version lives in `VERSION` (and mirrored into `src/version.ts`). It moves one step
at a time, single digits only: `0.0.1 → 0.0.9 → 0.1.0 → … → 0.9.9 → 1.0.0`. Run
`bun run bump` before a push; CI refuses a push to `main` that didn't bump it. Each
push to `main` builds the image for **amd64 and arm64** on native runners and
publishes `ghcr.io/zzzteph/operator:<version>` and `:latest`.
