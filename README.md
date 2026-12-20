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

## Point it at a model

operator talks to any OpenAI-compatible endpoint, so most hosted models work. Save a **profile**
— a provider, its endpoint, your API key and a model — and operator verifies the key against the
live endpoint before it keeps it. A few presets fill the endpoint for you:

| Provider  | Base URL                                            | Model name      |
| --------- | --------------------------------------------------- | --------------- |
| DeepSeek  | `https://api.deepseek.com/v1`                       | `deepseek-chat` |
| Qwen      | `https://dashscope.aliyuncs.com/compatible-mode/v1` | `qwen-max`      |
| GLM       | `https://open.bigmodel.cn/api/paas/v4`              | `glm-4`         |
| Kimi      | `https://api.moonshot.cn/v1`                        | `moonshot-v1-8k`|

The key stays on the server — stored keyed to the profile, used only server-side, never sent to
the browser. (With no profile, operator falls back to an `OPERATOR_PROVIDER_KEY` from the
environment.) If an endpoint does not report a dollar cost, the session meter shows tokens instead.

## A session

1. **New session.** A title and a goal in plain words — "find and chain vulns on the in-scope apps".
   Pick a saved profile; the session runs on whatever that profile holds each time it starts.
2. **Scope:** the assets it may touch, one per line. `example.com` is that one host and
   nothing else. `*.example.com` is every subdomain under it, but not `example.com` itself, so
   put both lines in if you want both. IPs, CIDR ranges and URLs work too, so five lab machines
   are five lines. You can change the list while it runs; the agent re-reads it before it
   touches a host it hasn't touched yet.
3. **Context** (optional) — creds, test cards, logins the agent may use to reach deeper. Use
   throwaway ones.
4. **Start.**

From there the session page fills in by itself. The overview has the findings by severity, the
worst ones at the top, how many hypotheses are proven or dropped, the attack paths, the scope, and
a live feed of what the agent is doing. Each of those has its own tab:

- **Findings** open in place to the request and response that prove them.
- **Hypotheses** open to the reasoning, the evidence and any screenshots, sorted by confidence.
- **Attack paths** read as numbered steps that end in the impact, with the hypotheses they rest on.
- **Endpoints** is everything it found, searchable and paged.
- **Evidence** collects the screenshots it took.
- **Activity** is the step log; the full transcript downloads as JSONL.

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
runs. You keep an eye on that and press **Stop** when you've seen enough — it ends the run right
away. There are no preset caps to guess up front; you watch the spend and decide.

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
