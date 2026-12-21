# operator

operator runs an AI model as an autonomous pentester. You give it a scope, a goal, and a
model endpoint. It does the recon, the testing, and the chaining on its own, and writes down
what it is trying as it goes — so you are not reading a wall of scanner output, you are watching
it think.

Everything shows up on one screen: each hypothesis it forms, whether it confirmed or dropped it,
the findings it stands behind, the endpoints it turned up, and the chains it built. You can stop
it at any point, run several at once, and see what each one is spending.

It is for authorized testing only: your own systems, a client engagement with a signed scope, a
lab, or a CTF. There is one kind of session for all of them. What makes them different is the
scope you give it, and getting the scope right is your job.

## Run it

```sh
docker run -d --name operator -p 8080:8080 -v operator-data:/data \
  -e OPERATOR_PASSWORD=choose-a-strong-one \
  ghcr.io/zzzteph/operator:latest
```

Open http://localhost:8080 and sign in as `admin`. If you skip `OPERATOR_PASSWORD`, the
password is `admin` too, and the logs warn you about it. That's fine on localhost; set a real
one before the port is reachable from anywhere else.

`OPERATOR_USER` / `OPERATOR_PASSWORD` seed that first admin only the first time the database
has no accounts. After that, accounts live in the database: an admin manages them under
**Users** (create people as `admin` or `user`, reset a password, change a role, delete), and
anyone can change their own password under **Account**. A `user` can run sessions but can't
touch other accounts; only an `admin` can. Change the default password from the UI, or seed a
strong one with `OPERATOR_PASSWORD` before the first run.

On a home network, add `--dns 1.1.1.1 --dns 8.8.8.8` to that command. Recon tools resolve
thousands of names in a burst, and a home router's resolver tends to give up under that load.
When it does, the agent can't reach the model API either, and the run stalls on retries.

## Point it at a model

operator talks to any OpenAI-compatible endpoint, so most hosted models work. Save a **profile**
— a provider, its endpoint, your API key and a model — and operator verifies the key against the
live endpoint before it keeps it. Presets fill in the endpoint and suggest models; these are
the suggestions as of December 2026:

| Provider | Base URL | Models (first is the default) |
| --- | --- | --- |
| DeepSeek | `https://api.deepseek.com/v1` | `deepseek-flash`, `deepseek-v4-pro` |
| Qwen (China / Intl) | `https://dashscope.aliyuncs.com/compatible-mode/v1` / `https://dashscope-intl.aliyuncs.com/compatible-mode/v1` | `qwen-plus`, `qwen-max`, `qwen-flash`, `qwen3.8-max`, `qwen3.7-plus`, `qwen3.8-flash` |
| GLM (China / Intl) | `https://open.bigmodel.cn/api/paas/v4` / `https://api.z.ai/api/paas/v4` | `glm-5.4`, `glm-5.3`, `glm-5.3-flash`, `glm-5.3-flashx`, `glm-5.2` |
| Kimi (China / Global) | `https://api.moonshot.cn/v1` / `https://api.moonshot.ai/v1` | `kimi-k3.1-pro`, `kimi-k3.1-pro-highspeed`, `kimi-k3` |
| Amazon Bedrock (Claude) | `https://bedrock-runtime.{region}.amazonaws.com/openai/v1` | `global.anthropic.claude-opus-5-5`, `global.anthropic.claude-sonnet-5-5`, `global.anthropic.claude-haiku-5-5`, `global.anthropic.claude-sonnet-4-6`, `global.anthropic.claude-haiku-4-5` |
| LiteLLM proxy | `http://localhost:4000/v1` | whatever `model_name` aliases your proxy config defines |

Bedrock uses its OpenAI-compatible endpoint: change the region in the URL, and give it a Bedrock
API key (a bearer token, not your AWS secret). The model is an inference-profile ID — `global.*`
is the cheapest and matches the listed price, while `us.*` / `eu.*` / `apac.*` are regional and
cost about 10% more. **List models** may return nothing there (Bedrock serves chat completions
only), so pick from the suggestions. LiteLLM points at your own proxy; the model is a
`model_name` alias from its config, and the key is your master or virtual key (from Docker, reach
a proxy on the host at `http://host.docker.internal:4000/v1`).

Providers rename and retire models every few months (DeepSeek switched `deepseek-chat` off in
July 2026; the `glm-4` and `moonshot-v1-8k` that older versions of operator suggested are no
longer in the current lineups), so don't trust this table for long. **List models** on the
profile form asks the endpoint which models your key can use right now.

The key stays on the server — stored keyed to the profile, used only server-side, never sent to
the browser. (With no profile, operator falls back to an `OPERATOR_PROVIDER_KEY` from the
environment.)

The provider APIs report tokens, not dollars, so operator needs each model's price per million
tokens to show what a run costs. It knows the list prices of every model the presets suggest
(DeepSeek, Qwen, GLM and Kimi, on both the international and China endpoints, and the Claude
models on Bedrock), so for those there's nothing to set up. A price typed on the profile overrides the list price, which is how
you'd handle a discount, or a model operator doesn't know. Without either, the meter shows
tokens only.

## A session

1. **New session.** A title and a goal in plain words — "find and chain vulns on the in-scope apps".
   Pick a saved profile; the session runs on whatever that profile holds each time it starts.
2. **Scope:** the assets it may touch, one per line. `example.com` is that one host and
   nothing else. `*.example.com` is every subdomain under it, but not `example.com` itself, so
   put both lines in if you want both. IPs, CIDR ranges and URLs work too, so five lab machines
   are five lines. Give it a `*.` wildcard (or a CIDR) with no concrete host and it enumerates
   the live targets itself — subdomains, then the web app on each — rather than waiting for a
   named host. You can change the list while it runs; the agent re-reads it before it
   touches a host it hasn't touched yet.
3. **Context** (optional) — creds, test cards, logins the agent may use to reach deeper. Use
   throwaway ones.
4. **Create and start.** The run begins right away. If it can't start (a bad key, a model
   that's gone), the session still gets saved and its page tells you why.

From there the session page fills in by itself. The overview has the findings by severity, the
worst ones at the top, how many hypotheses are proven or dropped, the attack paths, the scope, and
a live feed of what the agent is doing. Each of those has its own tab:

- **Findings** open in place to what's wrong, the impact, steps to reproduce, and the evidence:
  the exact HTTP request and response, each with a curl command that sends it again.
- **Hypotheses** open to the reasoning, the evidence and any screenshots, sorted by confidence.
- **Attack paths** read as numbered steps that end in the impact, with the hypotheses they rest on.
- **Endpoints** is everything it found, searchable and paged.
- **Evidence** collects the screenshots it took.
- **Activity** is the step log; the full transcript downloads as JSONL.

### Evidence you can check

A model will happily describe a request it never sent. So operator doesn't take the agent's word
for it: when the agent wants to prove something, it asks operator to send the request
(`operator_http_request`), and operator writes it to the socket itself, in scope only, and keeps
exactly what went out and what came back. A finding has to cite those exchanges. Without them it
is refused, and the agent is told why — a line like "GET /users/1 OR 1=1 → all user rows" doesn't
count. For things that aren't HTTP (an open service, a file left lying around) the agent gives the
exact command and its verbatim output instead, and the finding says it was reported by the agent.

Each captured exchange shows the raw request, the raw response (chunked bodies joined, gzip
decoded, large bodies kept to the first 256 KiB), timing, and a command that sends it again:
`curl` for normal requests, `printf … | nc` or `openssl s_client` for hand-written ones with odd
paths or duplicate headers. Copy, run, see the same thing.

Nothing opens in a pop-up, and you change the scope right on the overview.

## Built to stay out of your way at scale

A real run turns up thousands of endpoints and findings. Every list is filtered, sorted and paged
on the server, so the page stays quick whether a session has ten rows or ten thousand — the
browser only ever holds one page. Narrow things with the search box and the filter chips, sort by
confidence or severity, and page through. Long titles, URLs and evidence wrap or scroll inside
their box instead of breaking the layout.

## Profiles and extra tools

Save the setups you use as **profiles** — a provider, its endpoint, an API key and a model —
and pick one when you start a session instead of retyping it. operator verifies the key against
the live endpoint before saving, so a saved profile is a working one; the saved profile shows
**key set** and **✓ verified**. A profile is also where **MCP servers** go, local (a command)
or remote (a URL), to hand the agent more tools.

A session doesn't copy any of this. It reads its profile every time it starts, so if you swap
the key, move to a newer model or add a server, edit the profile and every session on it gets
the change on its next run. Full list of knobs is in [docs/CONFIG.md](docs/CONFIG.md).

## Stop and cost

Each session shows what it has spent and how many tokens and steps it has taken, live, as it
runs (in dollars when the model's price is known, see above). You keep an eye on that and press
**Stop** when you've seen enough — it ends the run right away. There are no preset caps to
guess up front; you watch the spend and decide.

**Delete** (next to Stop) gets rid of a session for good: everything it recorded, its log and
the run's working files. It asks once, inline, and stops a live run first. Take an export
before if you want to keep the results.

## When the agent gets stuck

Nobody sits at a run to answer it, so operator makes sure it never waits for someone:

- A run is unattended, so operator lets the agent use every tool outright — there are no approval
  prompts to stall on (it has a full shell regardless). Two things stay gated: it can't open
  questions, since no one would answer, and spawning subagents is capped (below). A refused
  question shows in the feed.
- Shell commands don't block it: the engine waits two minutes by default (ten at most), then moves
  the command to the background and tells the agent when it's done.
- A model call that goes silent is dropped by the engine after 15 minutes and retried, up to four
  times; after that the run ends with an error. If nothing at all comes from the agent for 15
  minutes, the session page says so, so you can Stop rather than wait.

A run ends when the agent says it's done, not just because it stopped talking. Models trained
as chat assistants like to stop halfway with a progress report and "want me to dig into X next?".
Nobody answers that in a run, so operator tells the agent to carry on, or to reply DONE if the
scope really is covered. If it stops again without doing anything in between, the run ends there.
The feed shows each of these.

Long scans don't get cut off either. When the agent ends its turn while a scan is still running in
the background, the run stays open and the page says what it's waiting for; the agent picks up
again by itself when the scan finishes. Stop ends it on the spot and cancels the scan.

The agent can fan work out to **subagents** — up to four running at once — to cover a big scope
faster. operator approves each spawn while under that limit and turns the rest down, telling the
agent to let one finish first; it hands every worker the same scope and recording rules, so the
swarm stays in bounds and its findings land in the same place. Each worker, and the cap, show in
the feed, and a running worker keeps the run open just like a scan.

Loops get a nudge, not a kill switch. The same call made three times (then six, nine…), or forty
tool calls without recording anything, puts a message in front of the agent at its next step:
use what you have, change approach, take stock. The feed marks each nudge in amber. Whether a run
that keeps going is worth it is still your call — there's no step limit, you press Stop.

The feed also says what the agent is doing, not just which tool it ran. The agent is asked to put
one sentence before each call ("Checking whether the order endpoint checks ownership…"), and that
line leads the entry, with the command under it. Calls it didn't explain get a plain label from
the command (port scan, crawl, HTTP request…).

## Authorization

Only run operator against systems you are allowed to test. It runs real scanners and sends real
traffic to whatever is in scope. Scope is held by the agent's instructions; nothing at the network
level stops it yet, so keep the list tight.

## From source

Needs [Bun](https://bun.sh).

```sh
bun install
bun run src/server.ts
```

The scanners (nuclei, subfinder, dnsx, httpx, katana, sqlmap, nmap, trufflehog) and a headless
Chromium are expected on `PATH`; the container image ships them. From source, install the ones you
want the agent to reach.
