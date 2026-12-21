/**
 * auth — login + session tokens in front of everything. operator drives real scanners
 * at real targets, so the UI must never be open on a shared network. Accounts live in the
 * store (users table, argon2id password hashes); this module only checks a password, binds
 * an in-memory token to a user, and reads it back from an HttpOnly cookie. Tokens are kept
 * in memory, so a restart logs everyone out and re-login is required.
 *
 * The first admin is seeded from the environment the first time the database has no users
 * (see store's migrate), and only then:
 *   OPERATOR_USER      that admin's username (default "admin")
 *   OPERATOR_PASSWORD  that admin's password (default "admin"; a startup warning is logged
 *                      while the seeded admin still has the default password)
 * After that, accounts are created and edited under Users in the UI.
 */
import { randomBytes } from "node:crypto";
import * as store from "./store.ts";

export const COOKIE = "op_sess";
const tokens = new Map<string, string>(); // token -> user id

/** Check a username/password against the store. Returns the user on success, else null. */
export function check(user: string, password: string): store.UserRow | null {
  return store.verifyUserPassword(user, password);
}

export function issueToken(userId: string): string {
  const tok = randomBytes(24).toString("base64url");
  tokens.set(tok, userId);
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
export function tokenOf(req: Request): string | null { return cookieValue(req); }

/** The signed-in user for this request, or null. A deleted user's token is dropped. */
export function currentUser(req: Request): store.UserRow | null {
  const tok = cookieValue(req);
  if (!tok) return null;
  const id = tokens.get(tok);
  if (!id) return null;
  const u = store.getUser(id);
  if (!u) { tokens.delete(tok); return null; }
  return u;
}
export function isAuthed(req: Request): boolean { return !!currentUser(req); }

export function setCookie(tok: string): string {
  // Lax + HttpOnly; no Secure so it works on plain http://localhost deployments
  return `${COOKIE}=${tok}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800`;
}
export function clearCookie(): string {
  return `${COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`;
}

/** Print the credential situation once at startup. */
export function announce(log: (s: string) => void) {
  const user = (process.env.OPERATOR_USER || "admin").trim().toLowerCase();
  // Warn only while the seeded admin still has the default password (and none was set in
  // the environment): once it's changed in the UI, verifySync fails and the warning stops.
  const usingDefault = !process.env.OPERATOR_PASSWORD && !!store.verifyUserPassword(user, "admin");
  if (usingDefault) {
    log(`┌─ operator login ───────────────────────────────────────────`);
    log(`│  user: ${user}   password: admin (the default)`);
    log(`│  WARNING: anyone who can reach this port can log in.`);
    log(`│  Change it under Users in the UI, or set OPERATOR_PASSWORD`);
    log(`│  before the first run, before exposing it beyond localhost.`);
    log(`└────────────────────────────────────────────────────────────`);
  } else {
    log(`login: accounts are in the database — manage them under Users in the UI`);
  }
}
