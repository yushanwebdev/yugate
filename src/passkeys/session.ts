/**
 * Browser sessions: a random token in a `__Host-` cookie, stored hashed. Accepted only by yugate's
 * pages (ADR-0002); `/mcp` and the admin API never read this cookie.
 */
export const SESSION_COOKIE = "__Host-yg_b";
/** Binds a setup or sign-in challenge to the browser that asked for it. */
export const PREAUTH_COOKIE = "__Host-yg_p";
const IDLE_MS = 15 * 60_000;
/** However busy it stays, a session ends this long after the sign-in that made it. */
const ABSOLUTE_MS = 12 * 60 * 60_000;

export interface BrowserSession {
  tokenHash: string;
  /** When the owner last passed a passkey check, in ms. */
  authAt: number;
}

export function randomToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

export function readCookie(request: Request, name: string): string | undefined {
  for (const part of (request.headers.get("Cookie") ?? "").split(";")) {
    const [key, ...value] = part.trim().split("=");
    if (key === name) return value.join("=");
  }
  return undefined;
}

/** `maxAge` 0 clears the cookie; omitted, it lasts until the browser closes. */
export function cookie(name: string, value: string, sameSite: "Lax" | "Strict", maxAge?: number): string {
  const age = maxAge === undefined ? "" : `; Max-Age=${maxAge}`;
  return `${name}=${value}; Path=/; Secure; HttpOnly; SameSite=${sameSite}${age}`;
}

/** A session for an owner who passed a passkey check at `now`. */
export async function createSession(sql: SqlStorage, now = Date.now()): Promise<string> {
  const token = randomToken();
  const hash = await sha256Hex(token);
  sql.exec("DELETE FROM browser_sessions WHERE expires_at <= ?", Date.now());
  sql.exec(
    "INSERT INTO browser_sessions (token_hash, created_at, last_used_at, auth_at, expires_at) VALUES (?, ?, ?, ?, ?)",
    hash,
    now,
    now,
    now,
    now + IDLE_MS,
  );
  return token;
}

/** The request's live session, whose 15 idle minutes start again within the 12 hours; null without one. */
export async function readSession(sql: SqlStorage, request: Request, now = Date.now()): Promise<BrowserSession | null> {
  const token = readCookie(request, SESSION_COOKIE);
  if (!token) return null;
  const tokenHash = await sha256Hex(token);
  const [row] = sql
    .exec<{ auth_at: number }>(
      "UPDATE browser_sessions SET last_used_at = ?, expires_at = MIN(?, created_at + ?) WHERE token_hash = ? AND expires_at > ? AND created_at > ? RETURNING auth_at",
      now,
      now + IDLE_MS,
      ABSOLUTE_MS,
      tokenHash,
      now,
      now - ABSOLUTE_MS,
    )
    .toArray();
  return row ? { tokenHash, authAt: row.auth_at } : null;
}

export async function endSession(sql: SqlStorage, request: Request): Promise<void> {
  const token = readCookie(request, SESSION_COOKIE);
  if (token) sql.exec("DELETE FROM browser_sessions WHERE token_hash = ?", await sha256Hex(token));
}
