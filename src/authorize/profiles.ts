/** The consent picker's view of the `profiles` table, which the admin area (plan step 5) owns. */
export interface Profile {
  id: string;
  name: string;
}

/** `default` first: it always exists (criterion 7) and is preselected. */
export const listProfiles = (sql: SqlStorage): Profile[] =>
  sql.exec<{ id: string; name: string }>("SELECT id, name FROM profiles ORDER BY name <> 'default', name").toArray();
