/**
 * One-time codes of the loopback sign-in (ADR-0002): 60 seconds, PKCE S256, bound to the browser
 * session that passed the passkey check, stored hashed. A spent code is kept while the admin session
 * it issued could live, so replaying it revokes that session.
 */
import { insertAdminSession, newAdminToken } from "../admin/session";
import { randomToken, sha256Hex } from "../passkeys/session";

const CODE_MS = 60_000;
const SESSION_MAX_MS = 12 * 60 * 60_000;

export interface CliLogin {
  codeChallenge: string;
  port: number;
  state: string;
  browserSessionHash: string;
}

export async function issueCode(sql: SqlStorage, login: CliLogin, now = Date.now()): Promise<string> {
  const code = randomToken();
  const [codeHash, stateHash] = await Promise.all([sha256Hex(code), sha256Hex(login.state)]);
  sql.exec(
    "DELETE FROM cli_logins WHERE (used_at IS NULL AND expires_at <= ?) OR expires_at <= ?",
    Date.now(),
    Date.now() - SESSION_MAX_MS,
  );
  sql.exec(
    "INSERT INTO cli_logins (code_hash, code_challenge, port, state_hash, browser_session_hash, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
    codeHash,
    login.codeChallenge,
    login.port,
    stateHash,
    login.browserSessionHash,
    now + CODE_MS,
  );
  return code;
}

const base64url = (bytes: ArrayBuffer) =>
  btoa(String.fromCharCode(...new Uint8Array(bytes))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");

// RFC 7636: 43 to 128 unreserved characters.
const VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;

/**
 * The admin session for a code and its verifier, or null. Any attempt spends the code; a second
 * attempt also revokes whatever the first one issued.
 */
export async function redeemCode(storage: DurableObjectStorage, code: string, verifier: unknown): Promise<string | null> {
  const codeHash = await sha256Hex(code);
  const challenge =
    typeof verifier === "string" && VERIFIER.test(verifier)
      ? base64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)))
      : null;
  const session = await newAdminToken();
  const { sql } = storage;
  const now = Date.now();
  // No await inside: of two redemptions at once, the second sees the first as done.
  const issued = storage.transactionSync(() => {
    const [row] = sql
      .exec<{ code_challenge: string; browser_session_hash: string; expires_at: number; used_at: number | null }>(
        "SELECT code_challenge, browser_session_hash, expires_at, used_at FROM cli_logins WHERE code_hash = ?",
        codeHash,
      )
      .toArray();
    if (!row) return false;
    if (row.used_at !== null) {
      sql.exec("DELETE FROM admin_sessions WHERE from_code_hash = ?", codeHash);
      return false;
    }
    sql.exec("UPDATE cli_logins SET used_at = ? WHERE code_hash = ?", now, codeHash);
    const browser = sql
      .exec("SELECT 1 FROM browser_sessions WHERE token_hash = ? AND expires_at > ?", row.browser_session_hash, now)
      .toArray();
    if (row.expires_at <= now || row.code_challenge !== challenge || !browser.length) return false;
    // The passkey check happened when the code was issued.
    insertAdminSession(sql, session.tokenHash, row.expires_at - CODE_MS, codeHash, now);
    return true;
  });
  return issued ? session.token : null;
}
