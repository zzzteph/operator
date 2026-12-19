# operator

operator runs an AI model as an autonomous pentester. You give it a scope, a goal, and a
model endpoint. It does the recon, the testing, and the chaining on its own, and writes down
what it is trying as it goes — so you are not reading a wall of scanner output, you are watching
it think.

Everything shows up on one board: each hypothesis it forms, whether it confirmed or dropped it,
the findings it stands behind, the endpoints it turned up, and the chains it built. You can stop
it at any point, run several at once, and see what each one is spending.

It is for authorized testing only: your own systems, a client engagement with a signed scope, or
a CTF.

## Run it

```sh
docker run -d --name operator -p 8080:8080 -v operator-data:/data \
  -e OPERATOR_PROVIDER_KEY=your-api-key \
  ghcr.io/zzzteph/operator:latest
```

Open http://localhost:8080.

## Point it at a model

operator talks to any OpenAI-compatible endpoint, so most hosted models work. You set the base
URL and the model name when you create a session; the API key lives in the server environment as
`OPERATOR_PROVIDER_KEY`. A few examples:

| Provider  | Base URL                                            | Model name      |
| --------- | --------------------------------------------------- | --------------- |
| DeepSeek  | `https://api.deepseek.com/v1`                       | `deepseek-chat` |
| Qwen      | `https://dashscope.aliyuncs.com/compatible-mode/v1` | `qwen-max`      |
| GLM       | `https://open.bigmodel.cn/api/paas/v4`              | `glm-4`         |
| Kimi      | `https://api.moonshot.cn/v1`                        | `moonshot-v1-8k`|

The key stays on the server. It is never written to the database and never sent to the browser.
If an endpoint does not report a dollar cost, the session meter shows tokens instead.

## A session

1. **New session.** A title and a goal in plain words — "find and chain vulns on the in-scope apps".
2. **Scope,** one entry per line. A domain covers all of its subdomains; hosts, URLs and CIDRs
   work too. The agent stays inside it, and you can change it while it runs.
3. **CTF or bug bounty,** then **Start.**

From there the board fills in on its own. Click a hypothesis to see its reasoning and evidence.
The findings and endpoints tabs are tables you can search and filter; the activity tab is the
raw step log if you want it.

## Built to stay out of your way at scale

A real run turns up thousands of endpoints and findings. Every list is filtered and paged on the
server, so the page stays quick whether a session has ten rows or ten thousand — the browser only
ever holds one page. Narrow things with the search box and the filter chips; the board shows a
count on each column and the top of the stack, and you filter to go deeper.

## Stop and cost

Each session shows what it has spent and how many steps it has taken. **Stop** ends it right away.
Set a maximum spend or step count when you create it and it stops itself when it gets there.

## Authorization

Only run operator against systems you are allowed to test. It runs real scanners and sends real
traffic to whatever is in scope.

## From source

Needs [Bun](https://bun.sh).

```sh
bun install
bun run src/server.ts
```

The scanners (nuclei, subfinder, dnsx, httpx, katana, sqlmap, nmap, trufflehog) and a headless
Chromium are expected on `PATH`; the container image ships them. From source, install the ones you
want the agent to reach.
