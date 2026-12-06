/**
 * The authorization point (001 plan "Shape"): checked synchronously, from the object's own records,
 * immediately before a request is sent upstream. Everything checked earlier (the token, the grant,
 * the catalog lookup) may have changed while a credential was refreshed or another call was served.
 */
import { endedBy } from "../grants/lifetime";

export interface Principal {
  grantId: string;
  profileId: string;
}

/**
 * True while the grant is not revoked or over its lifetime, the connection is still in the grant's
 * profile, and the connection is still at the generation the credential was read at.
 */
export function stillAllowed(
  sql: SqlStorage,
  { grantId, profileId }: Principal,
  connection: { id: string; generation: number },
  now = Date.now(),
): boolean {
  const [row] = sql
    .exec<{ created_at: number; last_seen_at: number | null }>(
      `SELECT g.created_at, g.last_seen_at FROM grant_meta g
        JOIN profile_connections pc ON pc.profile_id = g.profile_id
        JOIN connections c ON c.id = pc.connection_id
        WHERE g.grant_id = ? AND g.profile_id = ? AND g.revoked_at IS NULL AND c.id = ? AND c.generation = ?`,
      grantId,
      profileId,
      connection.id,
      connection.generation,
    )
    .toArray();
  return !!row && !endedBy({ createdAt: row.created_at, lastSeenAt: row.last_seen_at }, now);
}
