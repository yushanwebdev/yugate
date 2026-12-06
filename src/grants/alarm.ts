/**
 * The Durable Object's alarm (001 plan, Storage layout): retries revocation cleanups that failed,
 * ends grants past their lifetime, deletes Dynamic Client Registration clients that no grant refers
 * to after 24 hours, and sweeps expired library rows. It re-arms itself for the next piece of work
 * and sleeps when there is none; registering a client and a failed cleanup arm it again.
 */
import type { OAuthHelpers } from "@cloudflare/workers-oauth-provider";
import { UNAPPROVED } from "../authorize/register";
import { ABSOLUTE_MS, IDLE_MS } from "./lifetime";
import { cleanUpRevoked, markRevoked, retryDelay } from "./revoke";

/** An unapproved client lives this long. */
export const CLIENT_GRACE_MS = 24 * 60 * 60_000;
/** The alarm wakes a little after the moment a client turns 24 hours old. */
const SLACK_MS = 60_000;

/** `UNAPPROVED`, and no grant in the library either: an approval may be half-written. */
const PURGEABLE = `${UNAPPROVED}
  AND substr(k, 8) NOT IN (SELECT json_extract(v, '$.clientId') FROM oauth_kv WHERE k LIKE 'grant:%')`;

const nowS = (now: number) => Math.floor(now / 1000);

/** The earliest moment there is work to do, or null. */
export function nextWake(sql: SqlStorage, now = Date.now()): number | null {
  const times: number[] = [];
  const [cleanup] = sql
    .exec<{ attempts: number | null }>(
      "SELECT MIN(cleanup_attempts) AS attempts FROM grant_meta WHERE revoked_at IS NOT NULL AND cleanup_done_at IS NULL",
    )
    .toArray();
  if (cleanup && cleanup.attempts !== null) times.push(now + retryDelay(cleanup.attempts));
  const [client] = sql
    .exec<{ at: number | null }>(
      `SELECT MIN(json_extract(v, '$.registrationDate')) AS at FROM oauth_kv WHERE ${PURGEABLE} AND (exp IS NULL OR exp > ?)`,
      nowS(now),
    )
    .toArray();
  if (client && client.at !== null) times.push(client.at * 1000 + CLIENT_GRACE_MS + SLACK_MS);
  const [ending] = sql
    .exec<{ at: number | null }>(
      `SELECT MIN(MIN(created_at + ?, COALESCE(last_seen_at, created_at) + ?)) AS at FROM grant_meta WHERE revoked_at IS NULL`,
      ABSOLUTE_MS,
      IDLE_MS,
    )
    .toArray();
  if (ending && ending.at !== null) times.push(ending.at + 1000);
  return times.length ? Math.max(Math.min(...times), now + 1000) : null;
}

/** Arms the alarm for the next piece of work, unless it is armed for something sooner. */
export async function scheduleAlarm(storage: DurableObjectStorage, now = Date.now()): Promise<void> {
  const at = nextWake(storage.sql, now);
  if (at === null) return;
  const armed = await storage.getAlarm();
  if (armed === null || armed > at) await storage.setAlarm(at);
}

/** Grants past their lifetime that nobody presented again: revoked, with the library's rows to clean. */
function expireGrants(sql: SqlStorage, now: number): string[] {
  const ids = sql
    .exec<{ grant_id: string }>(
      "SELECT grant_id FROM grant_meta WHERE revoked_at IS NULL AND (created_at + ? <= ? OR COALESCE(last_seen_at, created_at) + ? <= ?)",
      ABSOLUTE_MS,
      now,
      IDLE_MS,
      now,
    )
    .toArray()
    .map((row) => row.grant_id);
  for (const id of ids) markRevoked(sql, id, "expired", now);
  return ids;
}

/** One alarm: all jobs, then the next wake-up. */
export async function runAlarm(storage: DurableObjectStorage, oauth: OAuthHelpers, now = Date.now()): Promise<void> {
  const sql = storage.sql;
  expireGrants(sql, now);
  const pending = sql
    .exec<{ grant_id: string }>("SELECT grant_id FROM grant_meta WHERE revoked_at IS NOT NULL AND cleanup_done_at IS NULL ORDER BY revoked_at")
    .toArray()
    .map((row) => row.grant_id);
  if (pending.length) await cleanUpRevoked(storage, oauth, pending);
  sql.exec(
    `DELETE FROM oauth_kv WHERE ${PURGEABLE} AND json_extract(v, '$.registrationDate') <= ?`,
    nowS(now - CLIENT_GRACE_MS),
  );
  sql.exec("DELETE FROM oauth_kv WHERE exp IS NOT NULL AND exp <= ?", nowS(now));
  await scheduleAlarm(storage, now);
}
