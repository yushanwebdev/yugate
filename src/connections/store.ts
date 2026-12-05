/** Connection records (001 plan, Storage layout). A label never changes once saved. */
import { hasKek, type KekSource, type Sealed } from "../crypto/envelope";
import { addMember } from "../profiles/store";
import { insertCredential } from "./credentials";

export type AuthKind = "api_key" | "none";

export interface NewConnection {
  id: string;
  label: string;
  url: string;
  auth: AuthKind;
  apiKey: Sealed | null;
  profileIds: string[];
}

/** Saves the connection, its credential and its memberships at once; false when the label is taken. */
export function saveConnection(storage: DurableObjectStorage, connection: NewConnection, now = Date.now()): boolean {
  const { id, label, url, auth, apiKey, profileIds } = connection;
  const { sql } = storage;
  return storage.transactionSync(() => {
    if (sql.exec("SELECT 1 FROM connections WHERE label = ?", label).toArray().length) return false;
    sql.exec(
      "INSERT INTO connections (id, label, upstream_url, auth_kind, status, generation, trust_ack_at, created_at) VALUES (?, ?, ?, ?, 'ready', 1, ?, ?)",
      id,
      label,
      url,
      auth,
      now,
      now,
    );
    if (apiKey) insertCredential(sql, id, "api_key", apiKey, now);
    for (const profile of profileIds) addMember(sql, profile, id);
    return true;
  });
}

type Row = { id: string; label: string; upstream_url: string; auth_kind: string; status: string };

/** What the owner may see: never a credential. A connection whose KEK is gone says which. */
export function listConnections(sql: SqlStorage, keks: KekSource) {
  return sql
    .exec<Row>("SELECT id, label, upstream_url, auth_kind, status FROM connections ORDER BY label")
    .toArray()
    .map((row) => {
      const profiles = sql
        .exec<{ name: string }>(
          "SELECT name FROM profiles JOIN profile_connections ON profile_id = id WHERE connection_id = ? ORDER BY name",
          row.id,
        )
        .toArray()
        .map((p) => p.name);
      const missingKek = sql
        .exec<{ kek_id: string }>("SELECT DISTINCT kek_id FROM credentials WHERE connection_id = ?", row.id)
        .toArray()
        .map((c) => c.kek_id)
        .find((kekId) => !hasKek(keks, kekId));
      return {
        label: row.label,
        url: row.upstream_url,
        auth: row.auth_kind,
        status: missingKek ? "key_missing" : row.status,
        profiles,
        ...(missingKek && { missingKek }),
      };
    });
}
