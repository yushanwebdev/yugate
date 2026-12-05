/**
 * Admin sessions: the command line's own token system (ADR-0002). A 256-bit random bearer token,
 * stored hashed, accepted only by the admin API; never at `/mcp`, and no harness token or browser
 * session is accepted in its place.
 */
import { randomToken, sha256Hex } from "../passkeys/session";

const IDLE_MS = 15 * 60_000;
const ABSOLUTE_MS = 12 * 60 * 60_000;
/** A command that changes anything needs a passkey sign-in this recent. */
export const STEP_UP_MS = 10 * 60_000;
// A prefix no harness token has, and a secret scanner can look for.
const PREFIX = "yga_";

export interface NewAdminSession {
  token: string;
  tokenHash: string;
}

export async function newAdminToken(): Promise<NewAdminSession> {
  const token = PREFIX + randomToken();
  return { token, tokenHash: await sha256Hex(token) };
}

/** Synchronous, so a code can be claimed and its session stored in one transaction. */
export function insertAdminSession(
  sql: SqlStorage,
  tokenHash: string,
  authAt: number,
  fromCodeHash: string | null,
  now = Date.now(),
): void {
  sql.exec("DELETE FROM admin_sessions WHERE expires_at <= ?", now);
  sql.exec(
    "INSERT INTO admin_sessions (token_hash, kind, created_at, last_used_at, auth_at, expires_at, from_code_hash) VALUES (?, 'cli', ?, ?, ?, ?, ?)",
    tokenHash,
    now,
    now,
    authAt,
    now + IDLE_MS,
    fromCodeHash,
  );
}

/** A session for an owner who passed a passkey check at `authAt`. */
export async function createAdminSession(sql: SqlStorage, authAt = Date.now(), now = Date.now()): Promise<string> {
  const { token, tokenHash } = await newAdminToken();
  insertAdminSession(sql, tokenHash, authAt, null, now);
  return token;
}

/** The bearer's live session, whose 15 idle minutes start again within the 12 hours; null without one. */
export async function readAdminSession(sql: SqlStorage, request: Request, now = Date.now()) {
  const token = /^bearer[\t ]+(yga_[A-Za-z0-9_-]{43})$/i.exec(request.headers.get("Authorization") ?? "")?.[1];
  if (!token) return null;
  const [row] = sql
    .exec<{ auth_at: number }>(
      "UPDATE admin_sessions SET last_used_at = ?, expires_at = MIN(?, created_at + ?) WHERE token_hash = ? AND expires_at > ? AND created_at > ? RETURNING auth_at",
      now,
      now + IDLE_MS,
      ABSOLUTE_MS,
      await sha256Hex(token),
      now,
      now - ABSOLUTE_MS,
    )
    .toArray();
  return row ? { authAt: row.auth_at } : null;
}
