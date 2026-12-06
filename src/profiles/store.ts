/** Profiles are named sets of connections; one connection can be in several (criterion 7). */
export interface Profile {
  name: string;
  /** Connection labels, sorted. */
  connections: string[];
}

export const profileId = (sql: SqlStorage, name: string): string | null =>
  sql.exec<{ id: string }>("SELECT id FROM profiles WHERE name = ?", name).toArray()[0]?.id ?? null;

export const connectionId = (sql: SqlStorage, label: string): string | null =>
  sql.exec<{ id: string }>("SELECT id FROM connections WHERE label = ?", label).toArray()[0]?.id ?? null;

const members = (sql: SqlStorage, id: string): string[] =>
  sql
    .exec<{ label: string }>(
      "SELECT label FROM connections JOIN profile_connections ON connection_id = id WHERE profile_id = ? ORDER BY label",
      id,
    )
    .toArray()
    .map((row) => row.label);

export const findProfile = (sql: SqlStorage, name: string): Profile | null => {
  const id = profileId(sql, name);
  return id === null ? null : { name, connections: members(sql, id) };
};

export const listProfiles = (sql: SqlStorage): Profile[] =>
  sql
    .exec<{ id: string; name: string }>("SELECT id, name FROM profiles ORDER BY name")
    .toArray()
    .map(({ id, name }) => ({ name, connections: members(sql, id) }));

/** False when the name is taken. */
export const createProfile = (sql: SqlStorage, name: string): boolean =>
  sql.exec("INSERT OR IGNORE INTO profiles (id, name) VALUES (?, ?) RETURNING id", crypto.randomUUID(), name).toArray()
    .length === 1;

export function addMember(sql: SqlStorage, profile: string, connection: string): void {
  sql.exec("INSERT OR IGNORE INTO profile_connections (profile_id, connection_id) VALUES (?, ?)", profile, connection);
}

/** False when the connection was not in the profile. */
export const removeMember = (sql: SqlStorage, profile: string, connection: string): boolean =>
  sql
    .exec(
      "DELETE FROM profile_connections WHERE profile_id = ? AND connection_id = ? RETURNING profile_id",
      profile,
      connection,
    )
    .toArray().length === 1;
