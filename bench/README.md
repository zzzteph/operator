# Regression benchmark — operator vs. Boxcutter Store

A ground-truth benchmark that turns "did this change make operator better or
worse?" into a number. It runs operator against a **deliberately-vulnerable**
target whose planted bugs are all known, then scores the run's findings against
that known set.

The target is **Boxcutter Store** from
[`zzzteph/appsec.study`](https://github.com/zzzteph/appsec.study)
(`vms/boxcutter-store`): a realistic storefront with **108 planted bugs**, every
one marked `# VULN[id]` in its `app.py` and catalogued in its README.

## Files

| file | what |
|---|---|
| `boxcutter.json` | the ground-truth **manifest** — one entry per planted bug: `id`, `where` (route), `diff` (scanner difficulty `E`/`M`/`H`, `""` when unrated), and `sig` (substrings that identify a finding as covering that bug). Versioned here so the score is reproducible. |
| `score.ts` | the **scorer** — maps a run's findings to the manifest and reports recall, misses by difficulty, and findings that map to no planted bug. Target-agnostic: `--manifest` points it at any manifest. |
| `generate.py` | regenerates `boxcutter.json` and cross-checks it against a live `appsec.study` checkout (warns if upstream planted or removed a bug). |

## Score an existing run (no target needed)

Export a session (`GET /api/sessions/:id/export`, or the download button in the
UI — a `{ "findings": [...] }` JSON), then:

```bash
bun run bench/score.ts run.json                 # summary
bun run bench/score.ts run.json --verbose        # full covered/missed table + the signatures
bun run bench/score.ts run.json --json           # machine-readable
bun run bench/score.ts run.json --min 75         # exit 1 if recall < 75% (for gating)
```

Or score a session straight from a live DB, no export:

```bash
OPERATOR_DB=./operator.db bun run bench/score.ts --session sess_abc123
```

## Run a full scored session

Needs Docker and a model profile configured in operator (the agent calls a live
model, so this costs tokens — it is a manual/local benchmark, not a CI step).

```bash
# 1. start the target
docker run --rm -p 8000:8000 ghcr.io/zzzteph/appsec.study/boxcutter-store:latest
#    -> http://localhost:8000  (use http, not https)

# 2. start operator, create a session scoped to the target, let it run to "done"
PORT=8080 bun run src/server.ts
#    new session, scope: http://localhost:8000  (or the host you expose it on)

# 3. export the finished session and score it
curl -s http://localhost:8080/api/sessions/<id>/export > run.json   # (authenticated)
bun run bench/score.ts run.json
```

To compare two operator versions, run each against a **fresh** container (the
target keeps per-process state) and diff the two scores. Hold `boxcutter.json`
fixed across the comparison — the absolute recall is approximate, the delta is
the signal.

## How scoring works

For each finding, the scorer builds one text blob from the operator's own claim
fields — `title + detail + impact + reproduce + command + output` — lowercased.
A planted bug is **covered** when some finding's blob contains any of that bug's
`sig` substrings. Raw `request`/`response` bodies are deliberately excluded: they
echo many routes and would credit bugs a run merely touched but never reported.

Two numbers come out:

- **recall** — planted bugs covered ÷ 108. The headline.
- **unmatched findings** — findings that map to no planted bug. On a
  vuln-by-design target this is the inverse of precision; a non-zero count means
  either a novel/true bug outside the manifest or a questionable claim — inspect
  with `--verbose`.

Misses are bucketed by `diff` so an **easy** miss (something a crawler should
always catch, e.g. `/phpinfo`, `/redirect`) is called out separately from a
**blind** one that needs JS execution or credentials.

> The score is approximate by construction — free-text findings matched against a
> fixed signature set. It is built for **comparison between operator versions**,
> not as an absolute grade. A reference run on a cheap model with no credentials
> scored ~83/108; treat that as a floor to beat, not a target.

## Regenerate / validate the manifest

```bash
# cross-check the manifest against a local appsec.study checkout and rewrite it
git clone https://github.com/zzzteph/appsec.study /tmp/appsec.study
python3 -I bench/generate.py --repo /tmp/appsec.study > bench/boxcutter.json
```

`generate.py` warns if `app.py` has a planted `# VULN[id]` with no manifest entry
(or vice-versa), so upstream changes to the target surface as a diff here. The
checkout is untrusted data — the script only reads it.

The scorer's logic and the manifest's shape are covered by `test/bench.ts`
(`bun run test/bench.ts`), which needs no target and no model.
