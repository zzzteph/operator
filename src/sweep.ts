/**
 * sweep — pure helpers for the breadth sweep (recorder-mcp's operator_sweep). No I/O: the tool does
 * the HTTP and the DB writes; this module only reads a response and decides title / tech / hit, so it
 * can be unit-tested without a network. A sweep runs ONE check across EVERY host in a cluster and
 * records per-host results, so "46 WordPress hosts" becomes 46 real outcomes instead of one asserted
 * for all — the live breadth a mass scope is about.
 */

export type SweepCheck = "probe" | "path" | "contains";

/** The page <title>, trimmed and length-capped. "" when there is none. */
export function extractTitle(resp: string): string {
  const m = (resp || "").match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  if (!m) return "";
  return m[1]!.replace(/\s+/g, " ").trim().slice(0, 120);
}

/** A short, best-effort tech fingerprint from headers + body markers. Triage, not ground truth. */
export function fingerprintTech(resp: string): string {
  const head = (resp || "").slice(0, 4000);
  const out: string[] = [];
  const server = head.match(/^server:\s*([^\r\n]+)/im)?.[1]?.trim();
  const powered = head.match(/^x-powered-by:\s*([^\r\n]+)/im)?.[1]?.trim();
  const gen = (resp || "").match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)/i)?.[1]?.trim();
  if (server) out.push(server);
  if (powered) out.push(powered);
  if (gen) out.push(gen);
  const body = resp || "";
  if (/wp-content|wp-json|wp-includes/i.test(body)) out.push("WordPress");
  if (/Drupal\.settings|\/sites\/default\/files|X-Generator:\s*Drupal/i.test(body)) out.push("Drupal");
  if (/typo3|t3-/i.test(body)) out.push("TYPO3");
  if (/mendix|mxui/i.test(body)) out.push("Mendix");
  if (/__NEXT_DATA__|_next\/static/i.test(body)) out.push("Next.js");
  return [...new Set(out.filter(Boolean))].slice(0, 4).join(", ");
}

/** Did this host match the sweep's hit condition?
 *  - probe:    never a "hit" — it is triage (live / title / tech), not a check.
 *  - path:     the path exists — 2xx, or 401/403 ("exists but protected").
 *  - contains: the response body contains the caller's marker. */
export function sweepHit(check: SweepCheck, status: number | null, response: string, marker?: string): boolean {
  const s = status ?? 0;
  if (check === "path") return (s >= 200 && s < 400) || s === 401 || s === 403;
  if (check === "contains") return !!marker && (response || "").includes(marker);
  return false;
}
