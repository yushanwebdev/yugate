/**
 * What `/mcp` checks of a grant besides the library's token check (ADR-0003): yugate's own record
 * is not revoked (the marker is set before the library's cleanup, which can fail part-way), the
 * grant is inside its lifetime, and the record agrees with the props the library holds for the
 * token (grant reference and profile).
 */
import { endedBy } from "../grants/lifetime";

export interface AdmittedGrant {
  grantId: string;
  profileId: string;
}

interface Row {
  grant_ref: string;
  profile_id: string;
  created_at: number;
  last_seen_at: number | null;
  revoked_at: number | null;
}

/** The grant the bearer token belongs to, or null when the request must get 401. */
export function admitGrant(sql: SqlStorage, bearer: string, props: unknown, now = Date.now()): AdmittedGrant | null {
  const grantId = bearer.split(":")[1];
  if (!grantId || typeof props !== "object" || props === null) return null;
  const [row] = sql
    .exec<Row & Record<string, SqlStorageValue>>(
      "SELECT grant_ref, profile_id, created_at, last_seen_at, revoked_at FROM grant_meta WHERE grant_id = ?",
      grantId,
    )
    .toArray();
  if (!row || row.revoked_at !== null) return null;
  if (endedBy({ createdAt: row.created_at, lastSeenAt: row.last_seen_at }, now)) return null;
  const { grantRef, profileId } = props as Record<string, unknown>;
  if (grantRef !== row.grant_ref || profileId !== row.profile_id) return null;
  return { grantId, profileId: row.profile_id };
}
