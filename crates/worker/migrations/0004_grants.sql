-- An index of grants for the admin screens (M5). The grant itself, its
-- refresh-token family and its last use live in the grant's Durable Object;
-- this table only says which grants exist.
CREATE TABLE grants (
  id         TEXT PRIMARY KEY,
  client_id  TEXT    NOT NULL,
  profile    TEXT    NOT NULL,
  version    INTEGER NOT NULL,
  created_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX grants_created ON grants (created_at);
