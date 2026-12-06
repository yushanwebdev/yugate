/**
 * An OAuth connection is pending until the owner has seen its tools and confirmed (criterion 6, review
 * round 2 B'1). It is added for the profiles named then (`pending_profiles`), shows no tools to any harness,
 * and joins them only through `confirmPending`, which needs a preview token: single use, 5 minutes, bound to
 * the connection's generation, a hash of the catalog that was shown and the profiles (and who is in
 * them) it was shown with. Nothing else adds a pending connection to a profile (a trigger refuses it).
 */
import { randomToken, sha256Hex } from "../passkeys/session";
import { findProfile, type Profile } from "../profiles/store";

export const PREVIEW_TOKEN_MS = 5 * 60_000;

/** The profile ids a pending connection was added for; null when it is not pending. */
export function pendingProfiles(sql: SqlStorage, connectionId: string): string[] | null {
  const [row] = sql.exec<{ pending_profiles: string | null }>("SELECT pending_profiles FROM connections WHERE id = ?", connectionId).toArray();
  if (!row?.pending_profiles) return null;
  return JSON.parse(row.pending_profiles) as string[];
}

/** The ids as names, for the owner to read. */
export const profileNames = (sql: SqlStorage, ids: string[]): string[] =>
  ids.map((id) => sql.exec<{ name: string }>("SELECT name FROM profiles WHERE id = ?", id).toArray()[0]?.name).filter((n): n is string => n !== undefined);

/** The intended profiles and who is in them now, by name. Only these profiles are read. */
export const profilesSnapshot = (sql: SqlStorage, ids: string[]): Profile[] =>
  profileNames(sql, ids)
    .sort()
    .map((name) => findProfile(sql, name))
    .filter((p): p is Profile => p !== null);

/** What the owner is shown of the profiles, as the token binds it: the same snapshot, serialised once. */
export const snapshotDigest = (snapshot: Profile[]): string => JSON.stringify(snapshot.map((p) => [p.name, p.connections]));

/** The digest of the profiles as they are now. */
export const profilesDigest = (sql: SqlStorage, ids: string[]): string => snapshotDigest(profilesSnapshot(sql, ids));

/** What the owner is shown of the tools. */
export const catalogDigest = (tools: unknown[]): Promise<string> => sha256Hex(JSON.stringify(tools));

/** A new preview token for the connection (its earlier ones end), shown once; only its hash is kept. */
export async function issuePreview(
  sql: SqlStorage,
  shown: { connectionId: string; generation: number; catalog: string; profiles: string },
  now = Date.now(),
): Promise<string> {
  const token = randomToken();
  const hash = await sha256Hex(token);
  sql.exec("DELETE FROM preview_tokens WHERE connection_id = ? OR expires_at <= ?", shown.connectionId, now - 60 * 60_000);
  sql.exec(
    "INSERT INTO preview_tokens (token_hash, connection_id, generation, catalog_sha256, profiles_seen, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
    hash, shown.connectionId, shown.generation, shown.catalog, shown.profiles, now + PREVIEW_TOKEN_MS,
  );
  return token;
}

export type Confirmation = { ok: true; profileIds: string[] } | { ok: false; error: "preview_required" | "preview_changed" | "not_pending" };

/**
 * Spends the token and, only if everything still is as it was shown, makes the connection join the profiles it
 * was added for. Synchronous from the check to the write: nothing can change in between. A token that does not
 * match what is there now is spent too; the owner previews again.
 */
export function confirmPending(
  sql: SqlStorage,
  connection: { id: string; generation: number; status: string },
  tokenHash: string,
  now: { catalog: string; profiles: string; at?: number },
): Confirmation {
  const at = now.at ?? Date.now();
  const ids = pendingProfiles(sql, connection.id);
  if (ids === null) return { ok: false, error: "not_pending" };
  const [row] = sql
    .exec<{ generation: number; catalog_sha256: string; profiles_seen: string }>(
      "UPDATE preview_tokens SET used_at = ? WHERE token_hash = ? AND connection_id = ? AND used_at IS NULL AND expires_at > ? RETURNING generation, catalog_sha256, profiles_seen",
      at, tokenHash, connection.id, at,
    )
    .toArray();
  if (!row) return { ok: false, error: "preview_required" };
  if (connection.status !== "ready" || row.generation !== connection.generation || row.catalog_sha256 !== now.catalog || row.profiles_seen !== now.profiles) {
    return { ok: false, error: "preview_changed" };
  }
  sql.exec("UPDATE connections SET pending_profiles = NULL WHERE id = ?", connection.id);
  for (const profile of ids) sql.exec("INSERT OR IGNORE INTO profile_connections (profile_id, connection_id) VALUES (?, ?)", profile, connection.id);
  return { ok: true, profileIds: ids };
}
