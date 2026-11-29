-- Versioned key/value rows for the core's compare-and-swap store: codes,
-- consent requests, DCR clients, rate-limit windows. `version` starts at 1
-- and every write bumps it; the Worker writes with
-- `UPDATE ... WHERE key = ? AND version = ?` and requires one changed row.
CREATE TABLE kv (
  key     TEXT PRIMARY KEY,
  version INTEGER NOT NULL,
  value   TEXT NOT NULL
) WITHOUT ROWID;

-- Client hosts that may reach consent (C23). Managed in admin from M5;
-- until then: wrangler d1 execute DB --command "INSERT INTO allowed_clients VALUES ('claude.ai')"
CREATE TABLE allowed_clients (
  host TEXT PRIMARY KEY
) WITHOUT ROWID;

-- Profiles offered on the consent page. M3 adds bindings and tool policy.
CREATE TABLE profiles (
  name        TEXT    NOT NULL,
  version     INTEGER NOT NULL,
  description TEXT    NOT NULL DEFAULT '',
  active      INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (name, version)
) WITHOUT ROWID;
