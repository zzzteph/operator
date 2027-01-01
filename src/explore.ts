/**
 * explore — pure helpers for the deterministic browser-breadth pass (operator_explore_hosts). The
 * tool does the chromium + HTTP + DB I/O; this module decides, without any I/O so it is unit-testable:
 *   • which of a target's hosts to visit this call (resume past already-explored, cap the batch), and
 *   • whether a host is a NEW distinct app (deep multi-page crawl) or a repeat of one already mapped
 *     (baseline: one screenshot + probe) — so 300 identical CMS homepages don't each get a full crawl.
 *
 * Policy (chosen): baseline EVERY live host (a screenshot + a probe, so nothing is invisible), and run
 * the deep crawl once per distinct app fingerprint. The dedup errs toward UNDER-merging: a fingerprint
 * it hasn't seen becomes a deep crawl, so two genuinely different apps are never silently collapsed.
 */
import { extractTitle, fingerprintTech } from "./sweep.ts";

export interface BaselineProbe { status: number | null; title: string; tech: string }

/** Read a raw HTTP response into the baseline signals the dedup key is built from. */
export function baselineOf(status: number | null, response: string): BaselineProbe {
  return { status, title: extractTitle(response), tech: fingerprintTech(response) };
}

/** A coarse "distinct app" key: tech fingerprint + normalized title + a status bucket. Same key ⇒
 *  treat as the same app template (baseline only). Under-dedupes by design — a new key just means one
 *  more deep crawl, never a merged-away app. */
export function appFingerprint(p: BaselineProbe): string {
  const title = (p.title || "").toLowerCase().replace(/\s+/g, " ").trim();
  const tech = (p.tech || "").toLowerCase();
  const bucket = p.status == null ? "dead" : p.status >= 500 ? "5xx" : p.status === 404 ? "404" : p.status >= 400 ? "4xx" : "live";
  return `${tech}\u0000${title}\u0000${bucket}`;
}

/** Which of a target's hosts to visit this call: skip already-explored (resume), then cap the batch.
 *  `remaining` is how many still-unexplored hosts are left for the next call. */
export function planExplore(hosts: string[], explored: Set<string>, cap: number): { toVisit: string[]; remaining: number } {
  const c = Math.max(0, cap | 0);
  const pending = hosts.filter((h) => h && !explored.has(h));
  return { toVisit: pending.slice(0, c), remaining: Math.max(0, pending.length - c) };
}

/** Decide baseline vs deep for a host given the fingerprints already deep-crawled this run. Mutates
 *  `seenDeep`: a NEW fingerprint becomes deep (and is remembered); a repeat, or a dead/error host
 *  (nothing to crawl), stays baseline. */
export function depthFor(fp: string, probe: BaselineProbe, seenDeep: Set<string>): "deep" | "baseline" {
  if (probe.status == null || probe.status >= 400) return "baseline";
  if (seenDeep.has(fp)) return "baseline";
  seenDeep.add(fp);
  return "deep";
}

/** The host_check outcome for an explored host: a reachable host is 'clean' (seen), an unreachable
 *  one is 'na' (nothing to see) — both count as explored so the breadth gate can clear on dead hosts. */
export function exploreOutcome(probe: BaselineProbe): "clean" | "na" {
  return probe.status == null ? "na" : "clean";
}
