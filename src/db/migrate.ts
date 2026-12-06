import { PASSKEYS_MIGRATION } from "./migrations/002-passkeys";
import { CONSENT_MIGRATION } from "./migrations/003-consent";
import { ADMIN_MIGRATION } from "./migrations/004-admin";
import { GRANTS_MIGRATION } from "./migrations/005-grants";
import { MCP_MIGRATION } from "./migrations/006-mcp";
import { UPSTREAM_MIGRATION } from "./migrations/007-upstream";
import { PENDING_MIGRATION } from "./migrations/008-pending";

/**
 * Append-only list of schema migrations; the index + 1 is the schema version kept in `meta`.
 * Later tables (001 plan, Storage layout) are added as new entries, never by editing old ones.
 */
const MIGRATIONS: string[] = [
  "CREATE TABLE oauth_kv (k TEXT PRIMARY KEY, v TEXT NOT NULL, exp INTEGER, meta TEXT)",
  PASSKEYS_MIGRATION,
  CONSENT_MIGRATION,
  ADMIN_MIGRATION,
  GRANTS_MIGRATION,
  MCP_MIGRATION,
  UPSTREAM_MIGRATION,
  PENDING_MIGRATION,
];

export function migrate(storage: DurableObjectStorage): void {
  storage.transactionSync(() => {
    storage.sql.exec("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)");
    const [row] = storage.sql.exec<{ value: string }>("SELECT value FROM meta WHERE key = 'schema'").toArray();
    const current = row ? Number(row.value) : 0;
    for (const statement of MIGRATIONS.slice(current)) storage.sql.exec(statement);
    storage.sql.exec("INSERT OR REPLACE INTO meta (key, value) VALUES ('schema', ?)", String(MIGRATIONS.length));
  });
}
