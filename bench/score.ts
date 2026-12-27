#!/usr/bin/env bun
/**
 * bench/score.ts — score an operator run against a ground-truth manifest.
 *
 * Measures how many planted bugs a run's findings cover (recall) and how many
 * findings map to no planted bug (the inverse of precision — unexpected or
 * out-of-scope claims). It reads the operator's own claim text per finding
 * (detail + impact + reproduce + command + output) and marks a bug covered when
 * that text contains any of the bug's signature substrings from the manifest.
 *
 * The absolute number is approximate by nature (free-text findings vs. a fixed
 * signature set); the *delta* between operator versions, manifest held fixed, is
 * the regression signal. Wire it into CI with --min to fail a drop below a floor.
 *
 *   # score an exported session JSON (GET /api/sessions/:id/export, or the
 *   # file the UI downloads — a top-level { findings: [...] } object)
 *   bun run bench/score.ts run.json
 *   bun run bench/score.ts run.json --verbose          # full covered/missed table
 *   bun run bench/score.ts run.json --json             # machine-readable
 *   bun run bench/score.ts run.json --min 75           # exit 1 if recall < 75%
 *
 *   # score a session straight from a live DB (no export needed)
 *   OPERATOR_DB=./operator.db bun run bench/score.ts --session sess_abc
 *
 *   # point at a different target's manifest
 *   bun run bench/score.ts run.json --manifest bench/boxcutter.json
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

export interface Bug { id: string; where: string; diff: string; sig: string[]; }
export interface Manifest { target: string; source: string; planted_count: number; planted: Bug[]; }
export interface ScoreResult {
  total: number; findings: number;
  covered: Bug[]; missed: Bug[]; recall: number;
  unmatched: number[];            // indexes of findings that matched no planted bug
  coveredBy: Map<string, number[]>; // bug id -> finding indexes that cover it
  byDiff(list: Bug[]): Record<string, number>;
}

// Fields that hold the operator's own description of a finding — the claim and
// its PoC. Deliberately NOT request/response: raw HTTP bodies echo many paths
// and would credit a bug the run merely touched but never reported.
export const CLAIM_FIELDS = ["title", "detail", "impact", "reproduce", "command", "output"];

/** One lowercased text blob per finding, from its claim fields only. */
export function claimText(f: Record<string, unknown>): string {
  return CLAIM_FIELDS.map((k) => (typeof f[k] === "string" ? (f[k] as string) : "")).join("\n").toLowerCase();
}

/** Pure scoring core: match a manifest's bugs against a run's findings. */
export function score(findings: Record<string, unknown>[], mf: Manifest): ScoreResult {
  const texts = findings.map(claimText);
  const matchedFinding = new Set<number>();
  const coveredBy = new Map<string, number[]>();
  const covered: Bug[] = [], missed: Bug[] = [];
  for (const bug of mf.planted) {
    const hits: number[] = [];
    texts.forEach((t, i) => { if (bug.sig.some((s) => s && t.includes(s))) hits.push(i); });
    if (hits.length) { covered.push(bug); coveredBy.set(bug.id, hits); hits.forEach((i) => matchedFinding.add(i)); }
    else missed.push(bug);
  }
  const total = mf.planted.length;
  return {
    total, findings: findings.length, covered, missed,
    recall: total ? (100 * covered.length) / total : 0,
    unmatched: findings.map((_, i) => i).filter((i) => !matchedFinding.has(i)),
    coveredBy,
    byDiff(list: Bug[]) {
      const c: Record<string, number> = { E: 0, M: 0, H: 0, "": 0 };
      for (const b of list) c[b.diff] = (c[b.diff] ?? 0) + 1;
      return c;
    },
  };
}

// ---- CLI ----

const DIFF_LABEL: Record<string, string> = { E: "easy", M: "needs a probe", H: "blind / hard", "": "unrated" };

function usage(msg?: string): never {
  if (msg) console.error("error: " + msg);
  console.error("usage: bun run bench/score.ts <run.json> [--manifest f] [--verbose] [--json] [--min pct]");
  console.error("       OPERATOR_DB=db bun run bench/score.ts --session <id> [--manifest f] ...");
  process.exit(msg ? 2 : 0);
}

function parseArgs(argv: string[]) {
  const o = { file: "", session: "", manifest: "", verbose: false, json: false, min: NaN };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--verbose" || a === "-v") o.verbose = true;
    else if (a === "--json") o.json = true;
    else if (a === "--help" || a === "-h") usage();
    else if (a === "--manifest") o.manifest = argv[++i] ?? usage("--manifest needs a path");
    else if (a === "--session") o.session = argv[++i] ?? usage("--session needs an id");
    else if (a === "--min") o.min = Number(argv[++i]);
    else if (a.startsWith("--")) usage("unknown flag " + a);
    else if (!o.file) o.file = a;
    else usage("unexpected argument " + a);
  }
  return o;
}

/** Pull the findings array out of whatever shape was handed in: a full session
 * export ({ findings: [...] }), a bare array, or a { data } wrapper. */
function findingsFrom(parsed: any): any[] {
  if (Array.isArray(parsed)) return parsed;
  if (parsed && Array.isArray(parsed.findings)) return parsed.findings;
  if (parsed && parsed.data && Array.isArray(parsed.data.findings)) return parsed.data.findings;
  usage("could not find a `findings` array in the input");
}

async function loadFindings(o: ReturnType<typeof parseArgs>): Promise<any[]> {
  if (o.session) {
    // Lazy — only touch the DB (and its env) when actually scoring a live session.
    const store = await import("../src/store.ts");
    const board = store.boardOf(o.session) as any;
    if (!board?.session) usage(`no session ${o.session} in the DB (set OPERATOR_DB?)`);
    return board.findings ?? [];
  }
  if (!o.file) usage("give a run.json path or --session <id>");
  let parsed: any;
  try { parsed = JSON.parse(readFileSync(o.file, "utf8")); }
  catch (e: any) { usage(`cannot read ${o.file}: ${e.message}`); }
  return findingsFrom(parsed);
}

async function cli() {
  const o = parseArgs(process.argv.slice(2));
  const manifestPath = o.manifest || resolve(import.meta.dir, "boxcutter.json");
  const mf: Manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const findings = await loadFindings(o);
  const r = score(findings, mf);

  if (o.json) {
    console.log(JSON.stringify({
      target: mf.target, planted: r.total, findings: r.findings,
      covered: r.covered.length, recall: Number(r.recall.toFixed(1)),
      missed: r.missed.map((b) => ({ id: b.id, diff: b.diff, where: b.where })),
      missed_by_diff: r.byDiff(r.missed),
      unmatched_findings: r.unmatched.length,
    }, null, 2));
  } else {
    const bar = (n: number, d: number) => { const w = 28, f = d ? Math.round((w * n) / d) : 0; return "█".repeat(f) + "░".repeat(w - f); };
    const md = r.byDiff(r.missed);
    console.log(`\n  operator vs. ${mf.target}  —  ${mf.source}`);
    console.log(`  ${r.findings} findings scored against ${r.total} planted bugs\n`);
    console.log(`  RECALL   ${bar(r.covered.length, r.total)}  ${r.covered.length}/${r.total}  (${r.recall.toFixed(0)}%)`);
    console.log(`  MISSED   ${r.missed.length}   ·   easy ${md.E}  ·  probe ${md.M}  ·  blind ${md.H}  ·  unrated ${md[""]}`);
    console.log(`  UNMATCHED findings (map to no planted bug): ${r.unmatched.length}${r.unmatched.length ? "  (see --verbose)" : ""}\n`);
    if (md.E) {
      console.log(`  ⚠  ${md.E} EASY bug(s) missed — these should never be skipped:`);
      for (const b of r.missed.filter((b) => b.diff === "E")) console.log(`       ${b.id.padEnd(22)} ${b.where}`);
      console.log("");
    }
    if (o.verbose) {
      console.log("  — missed —");
      for (const b of r.missed) console.log(`    ✗ [${b.diff || "-"}] ${b.id.padEnd(24)} ${b.where}  {${b.sig.join(" | ")}}`);
      console.log("\n  — covered —");
      for (const b of r.covered) console.log(`    ✓ [${b.diff || "-"}] ${b.id.padEnd(24)} ${b.where}  (${DIFF_LABEL[b.diff]})`);
      if (r.unmatched.length) {
        console.log("\n  — findings matching no planted bug —");
        for (const i of r.unmatched) {
          const d = String((findings[i] as any).detail || (findings[i] as any).title || "").replace(/\s+/g, " ").slice(0, 100);
          console.log(`    ? [${(findings[i] as any).severity ?? "?"}] ${d}`);
        }
      }
      console.log("");
    }
  }

  if (!Number.isNaN(o.min) && r.recall < o.min) {
    console.error(`FAIL: recall ${r.recall.toFixed(1)}% < required ${o.min}%`);
    process.exit(1);
  }
}

// Run the CLI only when invoked directly, so the test can import score() cleanly.
if (import.meta.main) cli();
