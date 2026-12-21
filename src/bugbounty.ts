/**
 * bugbounty — imports public bug-bounty program directories so a session can be
 * pre-filled with a real program's scope and rules. A program's published scope is
 * the authorization to test it; we bring in the OUT-OF-SCOPE list and rules too, not
 * just the targets, so the operator keeps enforcing scope.
 *
 * Source: arkadiyt/bounty-targets-data on GitHub (public, refreshed daily). We fetch
 * the per-platform JSON, normalize each program to a common shape, map its in-scope
 * assets onto operator's own scope kinds, and score how much of it operator can
 * actually drive (web / URL / wildcard / API / IP) versus what it can't (mobile apps,
 * source, hardware, binaries) — the "fit".
 *
 * The normalizers are pure and unit-tested; nothing here touches the network until
 * fetchPlatform/refresh is called, and the daily schedule only starts when the server
 * calls startRefreshSchedule().
 */
import * as store from "./store.ts";
import { parseScopeEntry, type ScopeEntry } from "./scope.ts";

const RAW = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/";

export interface Platform { id: string; label: string; url: string; normalize: (p: any) => BBProgramRow | null; }
export interface BBAsset { raw: string; type: string; kind?: string; value?: string; }
export interface BBProgramRow {
  pid: string; name: string; url: string; bounties: number; max_payout: number | null;
  fit_score: number; fit_label: string; web_assets: number; total_assets: number; scope_json: string;
}
export interface BBScope { inScope: BBAsset[]; outOfScope: string[]; rules: string; truncated?: number; }

const MAX_SCOPE = 500; // entries kept per program — enough for autofill, keeps the blob small

// Asset types we never try to treat as a web/network target, even if the identifier
// happens to look like one: app-store ids, packages, binaries, hardware, contracts.
const NONWEB = new Set([
  "google_play_app_id", "apple_store_app_id", "windows_app_store_app_id", "testflight",
  "source_code", "hardware", "downloadable_executables", "other_apk", "other_ipa",
  "smart_contract", "ai_model", "ios", "android", "iot", "device",
  "mobile-application", "mobile-application-android", "mobile-application-ios",
]);

/** Map a platform's (asset type, identifier) onto an operator scope entry, or null if operator can't drive it. */
export function mapToScope(type: string, idRaw: string): ScopeEntry | null {
  const t = (type || "").toLowerCase().trim();
  if (NONWEB.has(t)) return null;
  let id = (idRaw || "").trim();
  if (!id) return null;
  // A wildcard asset is sometimes written as a bare apex ("example.com"); make it "*.example.com".
  if (/wildcard/.test(t) && !id.includes("*")) {
    const h = id.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").replace(/\/.*$/, "").trim();
    if (h) id = "*." + h;
  }
  return parseScopeEntry(id);
}

/** Capability fit: how much of the in-scope surface operator can actually test. */
export function fitOf(web: number, total: number): { score: number; label: "high" | "medium" | "low" } {
  const score = total ? web / total : 0;
  const label = web === 0 ? "low" : score >= 0.75 ? "high" : score >= 0.34 ? "medium" : "low";
  return { score: Math.round(score * 100) / 100, label };
}

function slug(s: unknown): string {
  return String(s ?? "").toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 80) || "x";
}

/** Assemble a normalized program row from already-extracted pieces. Shared by every platform. */
export function build(
  pid: string, name: string, url: string, bounties: boolean, maxPayout: number | null,
  inRaw: { type: string; id: string }[], outRaw: string[], rules: string,
): BBProgramRow {
  const seen = new Set<string>();
  const inScope: BBAsset[] = [];
  for (const a of inRaw) {
    const id = (a.id || "").trim();
    if (!id) continue;
    const key = (a.type || "") + " " + id;
    if (seen.has(key)) continue;
    seen.add(key);
    const m = mapToScope(a.type, id);
    inScope.push(m ? { raw: id, type: a.type, kind: m.kind, value: m.value } : { raw: id, type: a.type });
  }
  const web = inScope.filter((a) => a.kind).length;
  const f = fitOf(web, inScope.length);
  const kept = inScope.slice(0, MAX_SCOPE);
  const scope: BBScope = {
    inScope: kept, outOfScope: outRaw.filter(Boolean).slice(0, 200), rules: (rules || "").slice(0, 4000),
    ...(inScope.length > kept.length ? { truncated: inScope.length - kept.length } : {}),
  };
  return {
    pid: slug(pid), name: (name || "").trim() || slug(pid), url: (url || "").trim(),
    bounties: bounties ? 1 : 0, max_payout: maxPayout != null && isFinite(maxPayout) ? maxPayout : null,
    fit_score: f.score, fit_label: f.label, web_assets: web, total_assets: inScope.length,
    scope_json: JSON.stringify(scope),
  };
}

// ---- per-platform normalizers (shapes confirmed against the live data) ----

export function normHackerone(p: any): BBProgramRow | null {
  const t = p?.targets || {};
  const inRaw = (t.in_scope || [])
    .filter((a: any) => a && a.eligible_for_submission !== false)
    .map((a: any) => ({ type: a.asset_type || "", id: a.asset_identifier || "" }));
  const outRaw = (t.out_of_scope || []).map((a: any) => a.asset_identifier || "");
  const rules = (t.in_scope || []).map((a: any) => a.instruction).filter(Boolean).join("\n\n");
  return build(p.handle || p.name, p.name, p.url, !!p.offers_bounties, null, inRaw, outRaw, rules);
}

export function normBugcrowd(p: any): BBProgramRow | null {
  const t = p?.targets || {};
  const inRaw = (t.in_scope || []).map((a: any) => ({ type: a.type || "", id: a.target || a.uri || "" }));
  const outRaw = (t.out_of_scope || []).map((a: any) => a.target || a.uri || a.name || "");
  const pid = String(p.url || "").split("/").filter(Boolean).pop() || p.name;
  const max = Number(p.max_payout);
  return build(pid, p.name, p.url, max > 0, isFinite(max) ? max : null, inRaw, outRaw, "");
}

export function normIntigriti(p: any): BBProgramRow | null {
  if (p?.status && p.status !== "open") return null;
  const t = p?.targets || {};
  const inRaw = (t.in_scope || []).map((a: any) => ({ type: a.type || "", id: a.endpoint || "" }));
  const outRaw = (t.out_of_scope || []).map((a: any) => a.endpoint || "");
  const rules = (t.in_scope || []).map((a: any) => a.description).filter(Boolean).join("\n\n");
  const max = Number(p.max_bounty?.value);
  return build(p.handle || p.id, p.name, p.url, max > 0, isFinite(max) ? max : null, inRaw, outRaw, rules);
}

export function normYeswehack(p: any): BBProgramRow | null {
  if (p?.disabled === true || p?.public === false) return null;
  const t = p?.targets || {};
  const inRaw = (t.in_scope || []).map((a: any) => ({ type: a.type || "", id: a.target || "" }));
  const outRaw = (t.out_of_scope || []).map((a: any) => a.target || "");
  const max = Number(p.max_bounty);
  const url = p.url || (p.id ? `https://yeswehack.com/programs/${p.id}` : "");
  return build(p.id || p.name, p.name, url, max > 0, isFinite(max) ? max : null, inRaw, outRaw, "");
}

export const PLATFORM_LIST: Platform[] = [
  { id: "hackerone", label: "HackerOne", url: RAW + "hackerone_data.json", normalize: normHackerone },
  { id: "bugcrowd", label: "Bugcrowd", url: RAW + "bugcrowd_data.json", normalize: normBugcrowd },
  { id: "intigriti", label: "Intigriti", url: RAW + "intigriti_data.json", normalize: normIntigriti },
  { id: "yeswehack", label: "YesWeHack", url: RAW + "yeswehack_data.json", normalize: normYeswehack },
];

export function isPlatform(x: string): boolean {
  return PLATFORM_LIST.some((p) => p.id === x);
}

/** Fetch and normalize one platform's directory. Network; throws on failure. */
export async function fetchPlatform(plat: Platform): Promise<BBProgramRow[]> {
  const res = await fetch(plat.url, {
    signal: AbortSignal.timeout(120000),
    headers: { "user-agent": "operator-bugbounty-importer" }, // generic client, no user identity
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} fetching ${plat.id}`);
  const data = await res.json();
  if (!Array.isArray(data)) throw new Error(`unexpected payload for ${plat.id}`);
  const rows: BBProgramRow[] = [];
  for (const p of data) {
    let row: BBProgramRow | null = null;
    try { row = plat.normalize(p); } catch { row = null; }
    if (row) rows.push(row);
  }
  return rows;
}

let refreshing = false;
let scheduled = false;

/** Refresh one platform (by id) or all. Per-platform failures keep the old cache. */
export async function refresh(only?: string): Promise<Record<string, { count: number } | { error: string } | { skipped: true }>> {
  if (refreshing) return { _busy: { skipped: true } } as any;
  refreshing = true;
  const result: Record<string, any> = {};
  try {
    for (const plat of PLATFORM_LIST) {
      if (only && plat.id !== only) continue;
      try {
        const rows = await fetchPlatform(plat);
        store.replaceBBPrograms(plat.id, rows);
        result[plat.id] = { count: rows.length };
      } catch (e: any) {
        result[plat.id] = { error: String(e?.message ?? e) };
      }
    }
  } finally {
    refreshing = false;
  }
  return result;
}

async function refreshIfStale(): Promise<void> {
  const meta = Object.fromEntries(store.bbMeta().map((m) => [m.platform, m.fetched_at]));
  const stale = PLATFORM_LIST.some((x) => !meta[x.id] || Date.now() - (meta[x.id] as number) > 20 * 60 * 60 * 1000);
  if (stale) { try { await refresh(); } catch { /* keep whatever we have */ } }
}

/** Start the daily refresh (and an initial fill shortly after boot if the cache is stale). */
export function startRefreshSchedule(): void {
  if (scheduled) return;
  scheduled = true;
  setTimeout(() => { void refreshIfStale(); }, 3000).unref?.();
  setInterval(() => { void refreshIfStale(); }, 24 * 60 * 60 * 1000).unref?.();
}
