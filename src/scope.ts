/**
 * scope — the rule the operator enforces: whatever the user declares is in scope,
 * strictly. A domain entry means that domain AND everything under it (all
 * subdomains + paths); a host/url entry is exact; a CIDR matches an IP range.
 *
 * Ported from boxcutter core/scope.py (eTLD+1 derivation) + extended for the
 * operator's declared-scope model. Pure, dependency-free, unit-testable.
 */

// Common multi-label public suffixes (need 3 labels for the registrable domain).
// Not the full PSL — the frequent country-code SLDs, same set boxcutter ships.
const MULTI_SUFFIX = new Set<string>([
  "co.uk","org.uk","gov.uk","ac.uk","me.uk","net.uk","sch.uk","ltd.uk","plc.uk",
  "com.au","net.au","org.au","gov.au","edu.au","id.au",
  "co.nz","org.nz","net.nz","govt.nz","ac.nz",
  "co.za","org.za","net.za",
  "com.br","net.br","gov.br","org.br",
  "co.jp","or.jp","ne.jp","go.jp","ac.jp",
  "co.in","net.in","org.in","gov.in","firm.in",
  "com.cn","net.cn","org.cn","gov.cn",
  "com.mx","com.ar","com.sg","com.tr","com.ua","com.pl","com.hk","com.tw",
  "co.kr","or.kr","co.il","co.id",
]);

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

/** Registrable domain (eTLD+1) of a host, e.g. api.staging.example.co.uk -> example.co.uk. */
export function registrableDomain(host: string): string {
  const h = hostOf(host);
  if (!h || isIp(h)) return h;
  const parts = h.split(".");
  if (parts.length <= 2) return h;
  const last2 = parts.slice(-2).join(".");
  if (MULTI_SUFFIX.has(last2)) return parts.slice(-3).join(".");
  return last2;
}

export type ScopeEntryKind = "domain" | "host" | "url" | "cidr";
export interface ScopeEntry { kind: ScopeEntryKind; value: string; }

/** Parse a raw scope line the user typed into a typed entry. */
export function parseScopeEntry(raw: string): ScopeEntry | null {
  const v = (raw ?? "").trim().toLowerCase();
  if (!v || v.startsWith("#")) return null;
  if (v.includes("/") && IPV4_RE.test(v.split("/")[0]!) && /^\d{1,2}$/.test(v.split("/")[1] ?? "")) {
    return { kind: "cidr", value: v };
  }
  if (v.includes("://")) return { kind: "url", value: v };
  const h = hostOf(v);
  if (!h) return null;
  if (isIp(h)) return { kind: "host", value: h };
  // A bare domain in scope means the domain + everything under it.
  return { kind: "domain", value: h };
}

export function parseScope(lines: string[] | string): ScopeEntry[] {
  const arr = Array.isArray(lines) ? lines : lines.split(/[\n,]/);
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

function ipInCidr(ip: string, cidr: string): boolean {
  const [net, bitsRaw] = cidr.split("/");
  const bits = Number(bitsRaw);
  const a = ipToInt(ip), b = ipToInt(net!);
  if (a === null || b === null || !(bits >= 0 && bits <= 32)) return false;
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return ((a & mask) >>> 0) === ((b & mask) >>> 0);
}

/**
 * Is a target (URL or host) inside the declared scope? Strict: anything not
 * matched by an entry is out. A domain entry matches the domain and any
 * subdomain; a host/url entry matches that exact host; a CIDR matches the IP.
 */
export function inScope(target: string, scope: ScopeEntry[]): boolean {
  const host = hostOf(target);
  if (!host) return false;
  for (const e of scope) {
    switch (e.kind) {
      case "domain":
        if (host === e.value || host.endsWith("." + e.value)) return true;
        break;
      case "host":
        if (host === e.value) return true;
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
