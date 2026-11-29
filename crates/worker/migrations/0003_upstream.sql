-- Upstream connections (M4): the connection record gains states for the
-- pin/authorize flow and a JSON document with the pinned endpoints, client
-- and era. The columns the MCP endpoint queries stay as they were.
-- Credentials are not stored here: they live sealed in the connection's
-- Durable Object.

CREATE TABLE connections_new (
  id            TEXT PRIMARY KEY,
  alias         TEXT NOT NULL UNIQUE,
  url           TEXT NOT NULL,
  trust         TEXT NOT NULL DEFAULT 'untrusted' CHECK (trust IN ('trusted', 'untrusted')),
  ttl_ms        INTEGER NOT NULL DEFAULT 60000,
  result_policy TEXT NOT NULL DEFAULT '{}',
  status        TEXT NOT NULL DEFAULT 'active'
                CHECK (status IN ('pending', 'unauthorized', 'active', 'suspended')),
  doc           TEXT NOT NULL DEFAULT '{}'      -- the core's Connection as JSON; '{}' for seeded rows
) WITHOUT ROWID;

INSERT INTO connections_new (id, alias, url, trust, ttl_ms, result_policy, status)
  SELECT id, alias, url, trust, ttl_ms, result_policy, status FROM connections;
DROP TABLE connections;
ALTER TABLE connections_new RENAME TO connections;
