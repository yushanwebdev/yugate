/** `grant_meta`: one row per approval, the unit of revocation (ADR-0003). */
import type { OAuthHelpers } from "@cloudflare/workers-oauth-provider";
import { OWNER_ID } from "../oauth/token-shape";

/** A grant ends this long after approval at the latest (criterion 3). */
const MAX_AGE_MS = 90 * 24 * 60 * 60_000;

export type Registration = "cimd" | "dcr";

export interface ActiveGrant {
  id: string;
  profileId: string;
  redirectUri: string;
  createdAt: number;
}

/** The client's approvals that could still be used: unrevoked, in age, and still in the library. */
export function activeGrants(sql: SqlStorage, clientId: string, now = Date.now()): ActiveGrant[] {
  return sql
    .exec<{ grant_id: string; profile_id: string; redirect_uri: string; created_at: number }>(
      `SELECT grant_id, profile_id, redirect_uri, created_at FROM grant_meta
        WHERE client_id = ? AND revoked_at IS NULL AND created_at > ?
          AND EXISTS (SELECT 1 FROM oauth_kv WHERE k = 'grant:${OWNER_ID}:' || grant_id AND (exp IS NULL OR exp > ?))
        ORDER BY created_at, grant_meta.rowid`,
      clientId,
      now - MAX_AGE_MS,
      Math.floor(now / 1000),
    )
    .toArray()
    .map((row) => ({
      id: row.grant_id,
      profileId: row.profile_id,
      redirectUri: row.redirect_uri,
      createdAt: row.created_at,
    }));
}

export interface NewGrant {
  grantId: string;
  grantRef: string;
  clientId: string;
  profileId: string;
  clientName: string;
  redirectUri: string;
  registration: Registration;
}

/** Records the approval and revokes the chosen older ones of the same client, in one transaction. */
export function recordApproval(storage: DurableObjectStorage, grant: NewGrant, revoke: string[], now = Date.now()): void {
  storage.transactionSync(() => {
    storage.sql.exec(
      `INSERT INTO grant_meta
        (grant_id, grant_ref, client_id, profile_id, client_name, redirect_uri, registration, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      grant.grantId,
      grant.grantRef,
      grant.clientId,
      grant.profileId,
      grant.clientName,
      grant.redirectUri,
      grant.registration,
      now,
    );
    for (const id of revoke) {
      storage.sql.exec(
        `UPDATE grant_meta SET revoked_at = ?, revoke_reason = 'reapproval'
          WHERE grant_id = ? AND client_id = ? AND revoked_at IS NULL`,
        now,
        id,
        grant.clientId,
      );
    }
  });
}

/**
 * Deletes the library's tokens and grant for revoked grants. `revoked_at` is already set, so a
 * failure leaves `cleanup_done_at` empty for the retry (plan step 6) and is not an error here.
 */
export async function cleanUpRevoked(sql: SqlStorage, oauth: OAuthHelpers, grantIds: string[]): Promise<void> {
  for (const id of grantIds) {
    try {
      await oauth.revokeGrant(id, OWNER_ID);
      sql.exec("UPDATE grant_meta SET cleanup_done_at = ? WHERE grant_id = ?", Date.now(), id);
    } catch {
      continue;
    }
  }
}
