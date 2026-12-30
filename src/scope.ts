/**
 * scope — the rule the operator enforces: whatever the user declares is in scope,
 * strictly, and nothing else.
 *
 *   example.com      that exact host only (any path or port), not its subdomains
 *   *.example.com    any subdomain of example.com at any depth, not example.com itself
 *   10.10.11.5       that one IP
 *   10.10.11.0/24    every IP in the range
 *   https://x.y/api  the URL's host
 *
 * Pure, dependency-free, unit-testable.
 */

/** The rules above in one paragraph, for the agent's briefing and the UI. */
export const SCOPE_RULES =
  "A plain domain (example.com) is that exact host only, not its subdomains. " +
  "*.example.com is any subdomain of example.com at any depth, but not example.com itself. " +
  "An IP is that one address, a CIDR is the whole range, and a URL covers its host.";

const HOST_RE = /^[a-z0-9._-]+$/;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

/** Hostname of a URL or bare host, lowercased, no scheme/port/path. "" if it isn't a host. */
export function hostOf(value: string): string {
  let v = (value ?? "").trim().toLowerCase();
  if (!v || /\s/.test(v)) return "";
  if (v.includes("://")) {
    try { v = new URL(v).hostname; } catch { return ""; }
  } else {
    // strip any path / port / userinfo on a bare "host:port/path"
    v = v.split("/")[0]!.split("@").pop()!.split(":")[0]!;
  }
  if (!v || !HOST_RE.test(v) || (!v.includes(".") && !isIp(v))) return "";
  return v.replace(/\.$/, "");
}

export function isIp(v: string): boolean {
  const m = v.match(IPV4_RE);
  if (!m) return false;
  return m.slice(1).every((o) => Number(o) <= 255);
}

// "domain" is the old meaning (domain + all subdomains). Stored entries are rewritten to
// "host" on open (see store.migrate); it is still matched as an exact host just in case.
export type ScopeEntryKind = "host" | "wildcard" | "url" | "cidr" | "domain";

/** Short human label for an entry kind. */
export function scopeKindLabel(kind: string): string {
  return ({ host: "exact host", domain: "exact host", wildcard: "any subdomain", url: "URL host", cidr: "IP range" } as Record<string, string>)[kind] ?? kind;
}
export interface ScopeEntry { kind: ScopeEntryKind; value: string; }

/** Parse a raw scope line the user typed into a typed entry. */
export function parseScopeEntry(raw: string): ScopeEntry | null {
  const v = (raw ?? "").trim().toLowerCase();
  if (!v || v.startsWith("#")) return null;
  if (v.includes("/") && IPV4_RE.test(v.split("/")[0]!) && /^\d{1,2}$/.test(v.split("/")[1] ?? "")) {
    return { kind: "cidr", value: v };
  }
  // *.example.com (optionally written with a scheme): every subdomain, not the apex.
  const bare = v.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  if (bare.startsWith("*.")) {
    const base = hostOf(bare.slice(2));
    return base && !isIp(base) ? { kind: "wildcard", value: "*." + base } : null;
  }
  if (v.includes("*")) return null; // a wildcard anywhere else is not a scope we understand
  if (v.includes("://")) return hostOf(v) ? { kind: "url", value: v } : null;
  const h = hostOf(v);
  if (!h) return null;
  // A plain domain or IP is that exact host. Subdomains need an explicit *.domain line.
  return { kind: "host", value: h };
}

function scopeLines(lines: string[] | string): string[] {
  return (Array.isArray(lines) ? lines.map(String) : String(lines ?? "").split(/[\n,]/)).map((l) => l.trim());
}

/** Lines that are neither blank, a # comment, nor a scope entry we understand. */
export function badScopeLines(lines: string[] | string): string[] {
  return scopeLines(lines).filter((l) => l && !l.startsWith("#") && !parseScopeEntry(l));
}

export function parseScope(lines: string[] | string): ScopeEntry[] {
  const arr = scopeLines(lines);
  const out: ScopeEntry[] = [];
  const seen = new Set<string>();
  for (const l of arr) {
    const e = parseScopeEntry(l);
    if (e && !seen.has(e.kind + e.value)) { seen.add(e.kind + e.value); out.push(e); }
  }
  return out;
}

function ipToInt(ip: string): number | null {
  const m = ip.match(IPV4_RE);
  if (!m) return null;
  return ((+m[1]! << 24) >>> 0) + (+m[2]! << 16) + (+m[3]! << 8) + +m[4]!;
}

export function ipInCidr(ip: string, cidr: string): boolean {
  const [net, bitsRaw] = cidr.split("/");
  const bits = Number(bitsRaw);
  const a = ipToInt(ip), b = ipToInt(net!);
  if (a === null || b === null || !(bits >= 0 && bits <= 32)) return false;
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return ((a & mask) >>> 0) === ((b & mask) >>> 0);
}

/** Number of addresses a CIDR spans (2^(32-bits)); 0 if it isn't a valid CIDR. The deterministic
 *  size of an enumerable range — the denominator for "did recon account for every IP in this range".
 *  A declared range is finite, so unlike a wildcard domain its completeness is checkable. */
export function cidrSize(cidr: string): number {
  const [net, bitsRaw] = (cidr || "").split("/");
  const bits = Number(bitsRaw);
  if (!net || !IPV4_RE.test(net) || !Number.isInteger(bits) || bits < 0 || bits > 32) return 0;
  return 2 ** (32 - bits);
}

/**
 * Is a target (URL or host) inside the declared scope? Strict: anything not
 * matched by an entry is out. A host/url entry matches that exact host, a
 * wildcard matches subdomains (not the apex), a CIDR matches the IP.
 */
export function inScope(target: string, scope: ScopeEntry[]): boolean {
  const host = hostOf(target);
  if (!host) return false;
  for (const e of scope) {
    switch (e.kind) {
      case "host":
      case "domain":
        if (host === e.value) return true;
        break;
      case "wildcard":
        if (host.endsWith(e.value.slice(1))) return true; // "*.example.com" → ".example.com"
        break;
      case "url": {
        const eh = hostOf(e.value);
        if (eh && host === eh) return true;
        break;
      }
      case "cidr":
        if (isIp(host) && ipInCidr(host, e.value)) return true;
        break;
    }
  }
  return false;
}

/** Human summary of why a target was allowed/denied — for the activity log. */
export function scopeDecision(target: string, scope: ScopeEntry[]): { allowed: boolean; reason: string } {
  const host = hostOf(target);
  if (!host) return { allowed: false, reason: `"${target}" is not a host` };
  const allowed = inScope(target, scope);
  return {
    allowed,
    reason: allowed ? `${host} is in scope` : `${host} is not in any scope entry`,
  };
}
