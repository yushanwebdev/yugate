/** The connection records `/mcp` reads: who is in a profile, and what the object knows of each. */
export interface ConnectionInfo {
  id: string;
  label: string;
  url: string;
  kind: "oauth" | "api_key" | "none";
  status: string;
  generation: number;
}

type Row = {
  id: string;
  label: string;
  upstream_url: string;
  auth_kind: ConnectionInfo["kind"];
  status: string;
  generation: number;
};

const info = (row: Row): ConnectionInfo => ({
  id: row.id,
  label: row.label,
  url: row.upstream_url,
  kind: row.auth_kind,
  status: row.status,
  generation: row.generation,
});

/** The connections of a profile, by label. */
export const profileConnections = (sql: SqlStorage, profileId: string): ConnectionInfo[] =>
  sql
    .exec<Row & Record<string, SqlStorageValue>>(
      `SELECT c.id, c.label, c.upstream_url, c.auth_kind, c.status, c.generation FROM connections c
        JOIN profile_connections pc ON pc.connection_id = c.id WHERE pc.profile_id = ? ORDER BY c.label`,
      profileId,
    )
    .toArray()
    .map(info);

export const connectionById = (sql: SqlStorage, id: string): ConnectionInfo | null => {
  const [row] = sql
    .exec<Row & Record<string, SqlStorageValue>>(
      "SELECT id, label, upstream_url, auth_kind, status, generation FROM connections WHERE id = ?",
      id,
    )
    .toArray();
  return row ? info(row) : null;
};
