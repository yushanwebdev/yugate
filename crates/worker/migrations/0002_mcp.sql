-- MCP endpoint state (M3): connections, which profile version binds which
-- connections and tools, approved tool snapshots, and the audit log.
-- Admin screens that manage these arrive in M5; until then they are seeded
-- with `wrangler d1 execute` (docs/deploy.md).

CREATE TABLE connections (
  id            TEXT PRIMARY KEY,
  alias         TEXT NOT NULL UNIQUE,            -- the `alias` in `alias__tool`; never changes
  url           TEXT NOT NULL,                   -- the upstream MCP endpoint
  trust         TEXT NOT NULL DEFAULT 'untrusted' CHECK (trust IN ('trusted', 'untrusted')),
  ttl_ms        INTEGER NOT NULL DEFAULT 60000,  -- freshness hint for tools/list
  result_policy TEXT NOT NULL DEFAULT '{}',      -- JSON, see result_policy.rs
  status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended'))
) WITHOUT ROWID;

-- A reduced tool definition, addressed by its canonical hash. `approved` is
-- set by the owner; a new or changed upstream definition arrives unapproved.
CREATE TABLE tool_snapshots (
  connection_id TEXT NOT NULL,
  hash          TEXT NOT NULL,
  definition    TEXT NOT NULL,
  approved      INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (connection_id, hash)
) WITHOUT ROWID;

CREATE TABLE bindings (
  profile       TEXT    NOT NULL,
  version       INTEGER NOT NULL,
  connection_id TEXT    NOT NULL,
  PRIMARY KEY (profile, version, connection_id)
) WITHOUT ROWID;

-- The allowlist: which approved snapshot of which upstream tool a profile
-- version exposes, and the argument constraints (JSON array, see policy.rs).
CREATE TABLE binding_tools (
  profile       TEXT    NOT NULL,
  version       INTEGER NOT NULL,
  connection_id TEXT    NOT NULL,
  tool_name     TEXT    NOT NULL,
  snapshot_hash TEXT    NOT NULL,
  constraints   TEXT    NOT NULL DEFAULT '[]',
  PRIMARY KEY (profile, version, connection_id, tool_name)
) WITHOUT ROWID;

-- Append-only: no code path updates or deletes these rows (enforced by a test).
CREATE TABLE audit (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  call_id         TEXT    NOT NULL,
  phase           TEXT    NOT NULL,
  at_ms           INTEGER NOT NULL,
  grant_id        TEXT    NOT NULL,
  client_id       TEXT    NOT NULL,
  profile         TEXT    NOT NULL,
  profile_version INTEGER NOT NULL,
  tool            TEXT    NOT NULL,
  connection_id   TEXT,
  args_bytes      INTEGER NOT NULL,
  args_digest     TEXT    NOT NULL,
  outcome         TEXT,
  result_bytes    INTEGER,
  result_digest   TEXT
);
CREATE INDEX audit_at ON audit (at_ms);
