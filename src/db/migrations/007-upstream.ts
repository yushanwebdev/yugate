/**
 * Signing in to OAuth upstream servers (001 plan step 8, ADR-0012). `upstream_flows` is one
 * authorization in progress, bound to a connection, its generation, the issuer and token endpoint,
 * and the browser cookie that started it; `state` is kept hashed and the PKCE verifier sealed
 * (ADR-0004) and wiped on first use. `tickets` are the single-use links that start a flow: from the
 * command line (`signin`) and, in step 9, from a harness (`reconnect`). Times in ms.
 */
export const UPSTREAM_MIGRATION = `
ALTER TABLE connections ADD COLUMN iss_advertised INTEGER NOT NULL DEFAULT 0;
ALTER TABLE connections ADD COLUMN oauth_scope TEXT;
CREATE TABLE upstream_flows (state_hash TEXT PRIMARY KEY, connection_id TEXT NOT NULL REFERENCES connections (id),
  generation INTEGER NOT NULL, purpose TEXT NOT NULL CHECK (purpose IN ('signin', 'reconnect')), grant_id TEXT,
  issuer TEXT NOT NULL, token_endpoint TEXT NOT NULL, oauth_client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
  resource TEXT, kek_id TEXT, dek_iv BLOB, wrapped_dek BLOB, verifier_iv BLOB, verifier_ct BLOB,
  browser_cookie_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER);
CREATE TABLE tickets (ticket_hash TEXT PRIMARY KEY, purpose TEXT NOT NULL CHECK (purpose IN ('signin', 'reconnect')),
  connection_id TEXT NOT NULL REFERENCES connections (id), grant_id TEXT, generation INTEGER NOT NULL,
  expires_at INTEGER NOT NULL, used_at INTEGER);
`;
