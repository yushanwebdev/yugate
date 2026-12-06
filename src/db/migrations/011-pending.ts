/**
 * Review round 2, B'1 (criterion 6): an OAuth connection is pending from the day it is added until the
 * owner has seen its tools and confirmed. `pending_profiles` holds the profiles it was added for (a JSON
 * array of profile ids; null once confirmed, and for every other connection), so the confirmation cannot
 * land anywhere else. A trigger makes joining a profile impossible while it is set, whichever code asks.
 * `preview_tokens` are what a confirmation needs: one live token per connection, bound to the generation,
 * the previewed catalog and the profile set it was shown with, single use, short lived.
 */
export const PENDING_MIGRATION = `
ALTER TABLE connections ADD COLUMN pending_profiles TEXT;
CREATE TRIGGER profile_connections_not_pending BEFORE INSERT ON profile_connections
WHEN (SELECT pending_profiles FROM connections WHERE id = NEW.connection_id) IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'connection is pending confirmation'); END;
CREATE TABLE preview_tokens (token_hash TEXT PRIMARY KEY, connection_id TEXT NOT NULL REFERENCES connections (id),
  generation INTEGER NOT NULL, catalog_sha256 TEXT NOT NULL, profiles_seen TEXT NOT NULL,
  expires_at INTEGER NOT NULL, used_at INTEGER);
`;
