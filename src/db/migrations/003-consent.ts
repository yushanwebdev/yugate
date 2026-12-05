/**
 * Approved grants (001 plan, Storage layout) and the consent pages waiting for an answer: what each
 * was shown with, keyed by the hash of its library handle, so the passkey challenge can be bound to
 * it (001 plan step 4). Times in ms.
 */
export const CONSENT_MIGRATION = `
CREATE TABLE grant_meta (grant_id TEXT PRIMARY KEY, grant_ref TEXT NOT NULL UNIQUE, client_id TEXT NOT NULL,
  profile_id TEXT NOT NULL, client_name TEXT NOT NULL, redirect_uri TEXT NOT NULL,
  registration TEXT NOT NULL CHECK (registration IN ('cimd', 'dcr')), created_at INTEGER NOT NULL,
  last_seen_at INTEGER, last_tool_ok_at INTEGER, rotated_at INTEGER, predecessor_used INTEGER,
  revoked_at INTEGER, revoke_reason TEXT, cleanup_done_at INTEGER);
CREATE TABLE consents (handle_hash TEXT PRIMARY KEY, auth_request TEXT NOT NULL, client_name TEXT NOT NULL,
  registration TEXT NOT NULL, expires_at INTEGER NOT NULL);
`;
