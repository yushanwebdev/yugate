/**
 * What the token endpoint wrapper and revocation retry need (001 plan step 6, ADR-0006). Times in
 * ms. `retired_refresh` keeps the hashes of replaced refresh tokens (until the grant ends), so a
 * replay of an old one is told from a guess; `cleanup_attempts` spaces the alarm's retries.
 */
export const GRANTS_MIGRATION = `
CREATE TABLE retired_refresh (grant_id TEXT NOT NULL, token_hash TEXT NOT NULL, retired_at INTEGER NOT NULL,
  PRIMARY KEY (grant_id, token_hash));
ALTER TABLE grant_meta ADD COLUMN cleanup_attempts INTEGER NOT NULL DEFAULT 0;
`;
