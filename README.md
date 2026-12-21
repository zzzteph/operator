# universal pentest operator

operator isn't a new scanner — it's an orchestrator. It drives the tools you already use
(nuclei, subfinder, dnsx, httpx, katana, sqlmap, nmap, a headless browser) with an AI model
deciding what to run, reading the output, forming and testing hypotheses, and chaining what it
finds. The judgment layer on top of the usual tooling, not magic.

Give it a scope and a goal; it handles the recon, the testing and the chaining on its own and
shows its work on one screen — every hypothesis, the findings it can prove, the endpoints it
turns up, the chains it builds. Stop it any time, run several at once, watch what each spends.

Authorized testing only — your own systems, a client engagement with a signed scope, a lab,
or a CTF. One kind of session for all of them; getting the scope right is on you.

## Install

```sh
docker run -d --name operator -p 8080:8080 -v operator-data:/data \
  -e OPERATOR_PASSWORD=choose-a-strong-one \
  ghcr.io/zzzteph/operator:latest
```

Open http://localhost:8080 and sign in as `admin` — the password is the one above, or `admin`
if you skipped it (change it under **Users**). On a home network, add `--dns 1.1.1.1 --dns
8.8.8.8`: recon resolves thousands of names at once and home routers choke on it.

Or from source, with [Bun](https://bun.sh):

```sh
bun install && bun run src/server.ts
```

The scanners (nuclei, subfinder, dnsx, httpx, katana, sqlmap, nmap, trufflehog) and a headless
Chromium are expected on `PATH`; the Docker image already bundles them.

## Use it

1. **Add a model.** Save a profile — provider, endpoint, API key, model. Any
   OpenAI-compatible endpoint works: DeepSeek, Qwen, GLM, Kimi, Amazon Bedrock, a LiteLLM
   proxy, or your own. The key stays on the server, is checked against the live endpoint
   before it's saved, and operator knows the preset models' prices, so the meter shows dollars.
2. **Start a session.** A title, a goal in plain words, and a scope — one target per line:
   `example.com` (that host), `*.example.com` (its subdomains), an IP, a CIDR, or a URL. Give
   it a wildcard with no concrete host and it enumerates the subdomains itself first.
3. **Watch it work.** The session page fills in live: findings (with the exact HTTP request and
   response behind each, and a curl that replays it), hypotheses, attack chains, endpoints,
   screenshots, and a feed of what it's doing. Press **Stop** when you've seen enough.

Findings carry real evidence: operator sends the proving request itself and keeps exactly what
went out and came back, so the agent can't take credit for a request it never made.

## Accounts

The first admin is seeded from `OPERATOR_USER` / `OPERATOR_PASSWORD` on a fresh database. After
that, an admin manages accounts under **Users** (role `admin` or `user`), and anyone changes
their own password under **Account**. A `user` runs sessions; only an `admin` manages people.

## Authorization — and whose fault it is

Only point it at systems you're allowed to test. operator doesn't invent anything exotic; it
runs real, well-known tools against the scope you give it, as hard as you let it. So if it
manages to break into your system, that's on you — either you ran it somewhere you had no
business running it, or your system really was that exposed. Nothing at the network level
stops it (scope is just the agent's instructions), so keep the list tight and keep your
authorization in writing.

---

Everything else — all the settings, pricing, the anti-stall behaviour, subagents and MCP
servers — is in [docs/CONFIG.md](docs/CONFIG.md); the how-and-why is in
[docs/DESIGN.md](docs/DESIGN.md).
