/**
 * `yugate grant list` and `yugate grant revoke <id>` (001 plan step 6, ADR-0003). The grant id travels
 * in the JSON body, because routes are exact paths. Listing shows no token and no stored props.
 */
import { endedBy, endsAt } from "../grants/lifetime";
import { revokeGrant } from "../grants/revoke";
import { admin, refuse, reply } from "./api";

const GRANT_ID = /^[A-Za-z0-9_-]{16}$/;

interface Row {
  grant_id: string;
  client_id: string;
  client_name: string;
  registration: string;
  profile_id: string;
  profile_name: string | null;
  created_at: number;
  last_seen_at: number | null;
  last_tool_ok_at: number | null;
  revoked_at: number | null;
  revoke_reason: string | null;
  cleanup_done_at: number | null;
}

const list = admin(({ storage: { sql } }) => {
  const now = Date.now();
  const grants = sql
    .exec<Row & Record<string, SqlStorageValue>>(
      `SELECT g.grant_id, g.client_id, g.client_name, g.registration, g.profile_id, p.name AS profile_name,
        g.created_at, g.last_seen_at, g.last_tool_ok_at, g.revoked_at, g.revoke_reason, g.cleanup_done_at
        FROM grant_meta g LEFT JOIN profiles p ON p.id = g.profile_id ORDER BY g.created_at, g.rowid`,
    )
    .toArray()
    .map((row) => {
      const times = { createdAt: row.created_at, lastSeenAt: row.last_seen_at };
      const status = row.revoked_at !== null ? "revoked" : endedBy(times, now) ? "expired" : "active";
      return {
        id: row.grant_id,
        clientId: row.client_id,
        clientName: row.client_name,
        registration: row.registration,
        profile: { id: row.profile_id, name: row.profile_name },
        createdAt: row.created_at,
        lastSeenAt: row.last_seen_at,
        lastToolOkAt: row.last_tool_ok_at,
        expiresAt: row.revoked_at === null ? endsAt(times) : null,
        revokedAt: row.revoked_at,
        revokeReason: row.revoke_reason,
        cleanupPending: row.revoked_at !== null && row.cleanup_done_at === null,
        status,
      };
    });
  return reply({ grants });
});

const revoke = admin(async ({ env, storage, input }) => {
  const { id } = input;
  if (typeof id !== "string" || !GRANT_ID.test(id)) return refuse(400, "invalid_id");
  const { OWNER: owner, OAUTH_PROVIDER: oauth } = env;
  if (!owner || !oauth) throw new Error("admin handler outside the object");
  // The same lock as `/token`: a refresh in flight finishes first, and is then discarded.
  const outcome = await owner.tokens.grants.run(id, () => revokeGrant(storage, oauth, id, "owner"));
  if (outcome === null) return refuse(503, "temporarily_unavailable", { "Retry-After": "5" });
  if (outcome === "unknown") return refuse(404, "unknown_grant");
  return reply({ id, status: outcome });
});

export const grantHandlers = {
  "/admin/grants": list,
  "/admin/grants/revoke": revoke,
};
