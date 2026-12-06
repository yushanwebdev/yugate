/**
 * Dynamic Client Registration admission (001 plan step 4), before the library: 30 registrations per
 * client IP an hour, in memory, and at most 100 clients that no grant refers to.
 */
const PER_IP = 30;
const WINDOW_MS = 60 * 60_000;
const MAX_UNAPPROVED = 100;
const PURGE_AFTER_S = 24 * 60 * 60;

export class RegistrationLimiter {
  private tries: { ip: string; at: number }[] = [];

  /** Records a registration and returns 0, or returns the seconds to wait without recording it. */
  take(ip: string, now = Date.now()): number {
    this.tries = this.tries.filter((t) => t.at > now - WINDOW_MS);
    const own = this.tries.filter((t) => t.ip === ip);
    const oldest = own[own.length - PER_IP];
    if (oldest) return Math.ceil((oldest.at + WINDOW_MS - now) / 1000);
    this.tries.push({ ip, at: now });
    return 0;
  }
}

export const UNAPPROVED = "k LIKE 'client:%' AND substr(k, 8) NOT IN (SELECT client_id FROM grant_meta)";

const unapproved = (sql: SqlStorage, nowS: number) =>
  sql.exec<{ n: number }>(`SELECT count(*) AS n FROM oauth_kv WHERE ${UNAPPROVED} AND (exp IS NULL OR exp > ?)`, nowS)
    .one().n;

const later = (seconds: number) =>
  Response.json(
    { error: "temporarily_unavailable" },
    { status: 429, headers: { "Retry-After": String(seconds), "Cache-Control": "no-store" } },
  );

/** The refusal to send for this `POST /register`, or null to let the library answer it. */
export function admitRegistration(request: Request, sql: SqlStorage, limiter: RegistrationLimiter): Response | null {
  const wait = limiter.take(request.headers.get("CF-Connecting-IP") ?? "unknown");
  if (wait) return later(wait);
  const nowS = Math.floor(Date.now() / 1000);
  if (unapproved(sql, nowS) < MAX_UNAPPROVED) return null;
  // Full: drop the clients a day old that were never approved, then count again.
  sql.exec(
    `DELETE FROM oauth_kv WHERE ${UNAPPROVED} AND json_extract(v, '$.registrationDate') < ?`,
    nowS - PURGE_AFTER_S,
  );
  return unapproved(sql, nowS) < MAX_UNAPPROVED ? null : later(WINDOW_MS / 1000);
}
