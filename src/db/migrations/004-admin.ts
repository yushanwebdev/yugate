/**
 * Admin sessions, CLI logins, profiles, connections and their credentials (001 plan step 5 and
 * Storage layout). Times in ms. The `default` profile always exists.
 */
export const ADMIN_MIGRATION = `
CREATE TABLE admin_sessions (token_hash TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK (kind IN ('cli', 'panel')),
  created_at INTEGER NOT NULL, last_used_at INTEGER NOT NULL, auth_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL, from_code_hash TEXT);
CREATE TABLE cli_logins (code_hash TEXT PRIMARY KEY, code_challenge TEXT NOT NULL, port INTEGER NOT NULL,
  state_hash TEXT NOT NULL, browser_session_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER);
CREATE TABLE profiles (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE);
INSERT INTO profiles (id, name) VALUES ('default', 'default');
CREATE TABLE connections (id TEXT PRIMARY KEY, label TEXT NOT NULL UNIQUE, upstream_url TEXT NOT NULL,
  auth_kind TEXT NOT NULL CHECK (auth_kind IN ('oauth', 'api_key', 'none')), status TEXT NOT NULL,
  generation INTEGER NOT NULL, issuer TEXT, authorization_endpoint TEXT, token_endpoint TEXT,
  registration TEXT CHECK (registration IN ('pre', 'cimd', 'dcr')), oauth_client_id TEXT, token_auth_method TEXT,
  redirect_uri TEXT, resource TEXT, api_key_header TEXT, trust_ack_at INTEGER, created_at INTEGER NOT NULL);
CREATE TABLE profile_connections (profile_id TEXT NOT NULL REFERENCES profiles (id),
  connection_id TEXT NOT NULL REFERENCES connections (id), PRIMARY KEY (profile_id, connection_id));
CREATE TABLE credentials (connection_id TEXT NOT NULL REFERENCES connections (id),
  kind TEXT NOT NULL CHECK (kind IN ('access_token', 'refresh_token', 'client_secret', 'api_key')),
  generation INTEGER NOT NULL, kek_id TEXT NOT NULL, dek_iv BLOB NOT NULL, wrapped_dek BLOB NOT NULL,
  iv BLOB NOT NULL, ciphertext BLOB NOT NULL, expires_at INTEGER, updated_at INTEGER NOT NULL,
  PRIMARY KEY (connection_id, kind));
`;
