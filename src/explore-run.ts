/**
 * explore-run — the execution of the browser-breadth pass for ONE target: visit each of its not-yet-
 * explored live hosts (bounded + resumable), baseline every host (a screenshot + probe) and deep-crawl
 * once per distinct app, and record it all (screenshots, assets, the app map, per-host 'explored'
 * checks). Shared by operator_explore_hosts (the agent-called tool) and the orchestrator's autonomous
 * pass, so both behave identically. The two environment-specific bits — an HTTP probe and a headless
 * browser visit — are INJECTED, so this is unit-testable with stubs (no chromium, no network). The DB
 * writes go straight to the shared store; host_checks are append-only keyed by (host,class), so the
 * tool and the autonomous pass can run against the same session without clobbering each other.
 */
import * as store from "./store.ts";
import { inScope, type ScopeEntry } from "./scope.ts";
import { crawlToMap } from "./spec.ts";
import { planExplore, appFingerprint, baselineOf, depthFor, exploreOutcome } from "./explore.ts";

export interface ExploreDeps {
  probe(url: string): Promise<{ status: number | null; body: string }>;
  visit(url: string, pages: number): Promise<any>; // browser runner JSON: {ok, pages:[{shot,title,url}], api, links, objects}
}
export interface ExploreResult {
  target: string; total: number; visited: number; reached: number; deep: number;
  shots: number; dead: number; oos: number; remaining: number; explored: number;
}

const CAP_DEFAULT = 120, CONCURRENCY = 4, DEEP_PAGES = 5;

/** Explore (up to `cap`) of a target's still-unexplored live hosts. Returns a summary, or `{error}`
 *  for an unknown target / a target with no hosts attached. */
export async function exploreTargetHosts(
  sessionId: string, targetId: string, scope: ScopeEntry[], deps: ExploreDeps,
  opts: { cap?: number; deepPages?: number; concurrency?: number } = {},
): Promise<ExploreResult | { error: string }> {
  if (!store.getTarget(sessionId, targetId)) return { error: "unknown target" };
  const all = store.targetHostList(sessionId, targetId);
  if (!all.length) return { error: "no hosts attached" };
  const { toVisit, remaining } = planExplore(all, store.exploredHostSet(sessionId, targetId), opts.cap ?? CAP_DEFAULT);
  const deepPages = opts.deepPages ?? DEEP_PAGES;
  const seenDeep = new Set<string>();
  const checks: { host: string; cls: string; outcome: string; evidence?: string }[] = [];
  let shots = 0, deep = 0, reached = 0, dead = 0, oos = 0, idx = 0;
  if (!toVisit.length) {
    return { target: targetId, total: all.length, visited: 0, reached: 0, deep: 0, shots: 0, dead: 0, oos: 0, remaining: 0, explored: store.exploredHostSet(sessionId, targetId).size };
  }
  const worker = async () => {
    while (idx < toVisit.length) {
      const host = toVisit[idx++]!;
      const url = `https://${host}/`;
      if (!inScope(url, scope)) { oos++; checks.push({ host, cls: "explored", outcome: "na", evidence: "out of scope" }); continue; }
      let probe;
      try { const x = await deps.probe(url); probe = baselineOf(x.status, x.body ?? ""); }
      catch { probe = baselineOf(null, ""); }
      const fp = appFingerprint(probe);
      const depth = depthFor(fp, probe, seenDeep);
      let res: any;
      try { res = await deps.visit(url, depth === "deep" ? deepPages : 1); } catch (e: any) { res = { ok: false, err: String(e?.message ?? e) }; }
      if (res?.ok) {
        reached++;
        for (const p of res.pages ?? []) if (p.shot) { store.attachScreenshot({ sessionId, path: p.shot, caption: `${p.title ?? ""} ${p.url}`.trim() }); shots++; }
        const assets = [
          ...(res.api ?? []).map((a: any) => ({ kind: "endpoint" as const, value: `${a.method} ${a.url}`, meta: { status: a.status } })),
          ...(res.links ?? []).map((l: string) => ({ kind: "url" as const, value: l })),
        ];
        if (assets.length) store.recordAssets(sessionId, assets);
        if (depth === "deep") {
          deep++;
          const feats = crawlToMap((res.api ?? []).map((x: any) => `${x.method ?? "GET"} ${x.url}`).join("\n")).features;
          const objs = (res.objects ?? []).map((o: any) => ({ type: o.type, id: o.id, note: "seen in a browser API call" }));
          if (feats.length || objs.length) store.setAppMap(sessionId, targetId, { features: feats, objects: objs });
        }
      } else if (probe.status == null) dead++;
      checks.push({ host, cls: "explored", outcome: exploreOutcome(probe), evidence: `${probe.status ?? "no-response"} ${probe.title} [${probe.tech}] ${depth}${res?.ok ? "" : " (browser n/a)"}`.replace(/\s+/g, " ").trim().slice(0, 200) });
    }
  };
  await Promise.all(Array.from({ length: Math.min(opts.concurrency ?? CONCURRENCY, toVisit.length) }, worker));
  store.recordHostChecks(sessionId, targetId, checks);
  store.syncIntents(sessionId);
  return {
    target: targetId, total: all.length, visited: toVisit.length, reached, deep, shots, dead, oos, remaining,
    explored: store.exploredHostSet(sessionId, targetId).size,
  };
}
