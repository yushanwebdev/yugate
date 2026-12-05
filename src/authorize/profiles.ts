/** The consent picker's view of the `profiles` table, which the admin area (plan step 5) owns. */
export interface Profile {
  id: string;
  name: string;
}

export function listProfiles(sql: SqlStorage): Profile[] {
  const exists = sql.exec("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'profiles'").toArray().length;
  // Without the table there is only `default`, which always exists (criterion 7).
  if (!exists) return [{ id: "default", name: "default" }];
  return sql.exec<{ id: string; name: string }>("SELECT id, name FROM profiles ORDER BY name <> 'default', name").toArray();
}
