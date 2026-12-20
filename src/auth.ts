/**
 * auth — a single admin login in front of everything. operator drives real scanners
 * at real targets, so the UI should never be open on a shared network. This is a thin
 * gate, not an identity system: one user, a password from the environment, an
 * in-memory session token in an HttpOnly cookie (cleared on restart → re-login).
 *
 *   OPERATOR_USER      username (default "admin")
 *   OPERATOR_PASSWORD  password (default "admin"; a warning is logged at startup while
 *                      the default is in use)
 */
import { randomBytes, timingSafeEqual } from "node:crypto";

export const COOKIE = "op_sess";
const USER = process.env.OPERATOR_USER || "admin";

const DEFAULT_PASSWORD = "admin";
const PASSWORD = process.env.OPERATOR_PASSWORD || DEFAULT_PASSWORD;
const usingDefault = !process.env.OPERATOR_PASSWORD;

/** Print the credential situation once at startup. */
export function announce(log: (s: string) => void) {
  if (usingDefault) {
    log(`┌─ operator login ───────────────────────────────────────────`);
    log(`│  user: ${USER}   password: ${DEFAULT_PASSWORD} (the default)`);
    log(`│  WARNING: anyone who can reach this port can log in.`);
    log(`│  Set OPERATOR_PASSWORD before exposing it beyond localhost.`);
    log(`└────────────────────────────────────────────────────────────`);
  } else {
    log(`login: user "${USER}", password from OPERATOR_PASSWORD`);
  }
}

const tokens = new Set<string>();

function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a), bb = Buffer.from(b);
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}

/** Check a username/password. Constant-time on both fields. */
export function check(user: string, password: string): boolean {
  // compare both regardless, so timing doesn't leak which field was wrong
  const u = safeEqual(user || "", USER);
  const p = safeEqual(password || "", PASSWORD);
  return u && p;
}

export function issueToken(): string {
  const tok = randomBytes(24).toString("base64url");
  tokens.add(tok);
  return tok;
}
export function revoke(tok: string) { tokens.delete(tok); }

function cookieValue(req: Request): string | null {
  const raw = req.headers.get("cookie") || "";
  for (const part of raw.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === COOKIE) return decodeURIComponent(v.join("="));
  }
  return null;
}

export function isAuthed(req: Request): boolean {
  const tok = cookieValue(req);
  return !!tok && tokens.has(tok);
}

export function tokenOf(req: Request): string | null { return cookieValue(req); }

export function setCookie(tok: string): string {
  // Lax + HttpOnly; no Secure so it works on plain http://localhost deployments
  return `${COOKIE}=${tok}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800`;
}
export function clearCookie(): string {
  return `${COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`;
}
export const username = USER;
