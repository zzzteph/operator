/**
 * findcheck — turn a recorded finding into a re-checkable fact. Pure logic here
 * (no network): given the finding's proving exchange and an oracle the agent
 * stated, decide whether a replay confirms the bug. The replay itself is done by
 * the recorder (it owns sendHttp + scope); this module decides replayability,
 * strips credentials for an unauth check, and judges the replay against the oracle.
 *
 * The point is precision you can trust: a finding is "verified" only when a strong
 * oracle actually held on a fresh request — a marker that must appear (SSTI's 49,
 * a leaked secret, a file's contents), a string that must be absent, or an exact
 * status. A request that merely returns the same status as before is "reproduced",
 * not verified, so weak status-echoes never inflate the precision number.
 */

export interface VerifySpec {
  /** Which cited exchange proves it (default: the first). */
  exchangeId?: string;
  /** A substring that MUST appear in the replay body (the marker oracle). */
  expect?: string;
  /** A substring that must NOT appear in the replay body. */
  absent?: string;
  /** The exact status the replay must return. */
  status?: number;
  /** Replay with Authorization / Cookie / API-key headers removed, to prove it works unauthenticated. */
  stripAuth?: boolean;
}

export type Verdict = "verified" | "refuted" | "unverified";
export interface VerifyResult {
  status: Verdict;
  oracle: string;   // short label of what was checked
  detail: string;   // human line
  replayedStatus: number | null;
  at: number;
}

export const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

/** Does the spec carry at least one strong oracle (marker / absent / explicit status)? */
export function hasStrongOracle(spec: VerifySpec): boolean {
  return !!(spec.expect?.trim() || spec.absent?.trim() || typeof spec.status === "number");
}

/** Whether we may replay this method automatically. Unsafe methods need a strong oracle
 *  (the agent asserting the replay is meaningful) — we never blind-replay a state change. */
export function replayable(method: string, spec: VerifySpec): { ok: boolean; reason?: string } {
  const m = (method || "GET").toUpperCase();
  if (SAFE_METHODS.has(m)) return { ok: true };
  if (hasStrongOracle(spec)) return { ok: true };
  return { ok: false, reason: `${m} is state-changing and no oracle (verify.expect/absent/status) was given` };
}

/** Remove credential-bearing headers from a raw HTTP request (for an unauthenticated replay). */
export function stripAuthHeaders(raw: string): string {
  const DROP = /^(authorization|cookie|x-api-key|x-auth-token|x-access-token|x-csrf-token|authentication)\s*:/i;
  return raw
    .split(/\r?\n/)
    .filter((line) => !DROP.test(line))
    .join("\r\n");
}

/** Judge a replay against the oracle. Pure: the caller does the network and passes the result
 *  (or null + a reason when it could not replay). */
export function judge(opts: {
  method: string;
  originalStatus: number | null;
  spec: VerifySpec;
  replay: { status: number | null; body: string } | null;
  reason?: string; // why replay is null (not replayable / network error / out of scope)
}): VerifyResult {
  const at = Date.now();
  const base = { replayedStatus: opts.replay?.status ?? null, at };
  if (!opts.replay) {
    return { status: "unverified", oracle: "none", detail: opts.reason || "could not replay the proving request", ...base };
  }
  const body = opts.replay.body || "";
  const st = opts.replay.status;
  const checks: string[] = [];
  let strong = false;
  let failed = false;

  if (opts.spec.expect?.trim()) {
    strong = true;
    const present = body.includes(opts.spec.expect);
    checks.push(present ? `marker present` : `marker "${clip(opts.spec.expect)}" MISSING`);
    if (!present) failed = true;
  }
  if (opts.spec.absent?.trim()) {
    strong = true;
    const gone = !body.includes(opts.spec.absent);
    checks.push(gone ? `"${clip(opts.spec.absent)}" absent as required` : `"${clip(opts.spec.absent)}" still present`);
    if (!gone) failed = true;
  }
  if (typeof opts.spec.status === "number") {
    strong = true;
    const match = st === opts.spec.status;
    checks.push(match ? `status ${st}` : `status ${st ?? "none"} ≠ expected ${opts.spec.status}`);
    if (!match) failed = true;
  }

  const authNote = opts.spec.stripAuth ? " (unauthenticated replay)" : "";
  if (strong) {
    if (failed) return { status: "refuted", oracle: "oracle", detail: `oracle failed${authNote}: ${checks.join("; ")}`, ...base };
    return { status: "verified", oracle: "oracle", detail: `oracle held${authNote}: ${checks.join("; ")}`, ...base };
  }
  // No strong oracle → at best a weak status-echo: reproduced, but not counted as verified.
  const same = st != null && st === opts.originalStatus;
  return {
    status: "unverified",
    oracle: "status-only",
    detail: same
      ? `reproduced status ${st}${authNote} but no marker oracle — add verify.expect to confirm`
      : `replay returned ${st ?? "no status"} (was ${opts.originalStatus ?? "?"})${authNote}; no oracle to confirm`,
    ...base,
  };
}

function clip(s: string, n = 40): string { return s.length > n ? s.slice(0, n - 1) + "…" : s; }
