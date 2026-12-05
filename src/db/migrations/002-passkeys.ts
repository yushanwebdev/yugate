/** Owner passkeys, one-use challenges, the setup marker and browser sessions (001 plan step 3). Times in ms. */
export const PASSKEYS_MIGRATION = `
CREATE TABLE passkeys (cred_id TEXT PRIMARY KEY, public_key BLOB NOT NULL, counter INTEGER NOT NULL,
  transports TEXT NOT NULL, backed_up INTEGER NOT NULL, label TEXT NOT NULL, created_at INTEGER NOT NULL,
  last_used_at INTEGER);
CREATE TABLE challenges (id TEXT PRIMARY KEY, purpose TEXT NOT NULL, challenge TEXT NOT NULL,
  binding_hash TEXT, bound_cookie_hash TEXT NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE setup (id INTEGER PRIMARY KEY CHECK (id = 1), consumed_at INTEGER NOT NULL);
CREATE TABLE browser_sessions (token_hash TEXT PRIMARY KEY, created_at INTEGER NOT NULL,
  last_used_at INTEGER NOT NULL, auth_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
`;
