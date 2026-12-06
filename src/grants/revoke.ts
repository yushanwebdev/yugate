/**
 * Durable revocation (ADR-0003): `grant_meta.revoked_at` is set first and is what `/token` (and,
 * from step 7, `/mcp`) honours, so a grant is dead at once. The library's cleanup comes second and
 * may fail part-way; the alarm retries until no token key and no grant key of the grant remain.
 */
import type { OAuthHelpers } from "@cloudflare/workers-oauth-provider";
import { logError } from "../log/logger";
import { OWNER_ID } from "../oauth/token-shape";
import { scheduleAlarm } from "./alarm";

export type Revoked = "revoked" | "already_revoked" | "unknown";

/** Why a grant was revoked; shown by `yugate grant list`. */
export type Reason = "owner" | "reapproval" | "refresh_reuse" | "code_reuse" | "client_revoked" | "expired" | "library";

/** Marks the grant revoked; true when this call did, false when it already was or does not exist. */
export function markRevoked(sql: SqlStorage, grantId: string, reason: Reason | string, now = Date.now()): boolean {
  return (
    sql
      .exec(
        "UPDATE grant_meta SET revoked_at = ?, revoke_reason = ?, cleanup_done_at = NULL WHERE grant_id = ? AND revoked_at IS NULL RETURNING 1 AS done",
        now,
        reason,
        grantId,
      )
      .toArray().length > 0
  );
}

/** Seconds-to-ms pause before the next retry: a minute, doubling, at most an hour. */
export const retryDelay = (attempts: number): number => Math.min(60_000 * 2 ** Math.max(attempts - 1, 0), 3_600_000);

/** True while the library still holds a key of the grant that is not expired. */
function leftOver(sql: SqlStorage, grantId: string, nowS: number): boolean {
  const prefix = `token:${OWNER_ID}:${grantId}:`;
  return (
    sql
      .exec(
        `SELECT 1 FROM oauth_kv WHERE (k = ? OR (k >= ? AND k < ?)) AND (exp IS NULL OR exp > ?) LIMIT 1`,
        `grant:${OWNER_ID}:${grantId}`,
        prefix,
        `${prefix}\u{10FFFF}`,
        nowS,
      )
      .toArray().length > 0
  );
}

/**
 * Deletes the library's tokens and grant for revoked grants and records that it worked. A failure,
 * or anything left afterwards, leaves `cleanup_done_at` empty, counts an attempt and schedules the
 * alarm; the marker already refuses the grant, so none of this is an error to the caller.
 */
export async function cleanUpRevoked(storage: DurableObjectStorage, oauth: OAuthHelpers, grantIds: string[]): Promise<void> {
  const sql = storage.sql;
  let failed = false;
  for (const id of grantIds) {
    let clean = false;
    try {
      await oauth.revokeGrant(id, OWNER_ID);
      clean = !leftOver(sql, id, Math.floor(Date.now() / 1000));
    } catch (error) {
      logError(error, { code: "revoke_cleanup_failed", grantId: id });
    }
    if (clean) {
      sql.exec("UPDATE grant_meta SET cleanup_done_at = ? WHERE grant_id = ?", Date.now(), id);
      sql.exec("DELETE FROM retired_refresh WHERE grant_id = ?", id);
    } else {
      failed = true;
      sql.exec("UPDATE grant_meta SET cleanup_done_at = NULL, cleanup_attempts = cleanup_attempts + 1 WHERE grant_id = ?", id);
    }
  }
  if (failed) await scheduleAlarm(storage);
}

/** Revokes one grant by the owner's or the wrapper's decision, and cleans up behind the marker. */
export async function revokeGrant(
  storage: DurableObjectStorage,
  oauth: OAuthHelpers,
  grantId: string,
  reason: Reason | string,
): Promise<Revoked> {
  const [row] = storage.sql
    .exec<{ revoked_at: number | null }>("SELECT revoked_at FROM grant_meta WHERE grant_id = ?", grantId)
    .toArray();
  if (!row) return "unknown";
  if (row.revoked_at !== null) return "already_revoked";
  markRevoked(storage.sql, grantId, reason);
  await cleanUpRevoked(storage, oauth, [grantId]);
  return "revoked";
}
