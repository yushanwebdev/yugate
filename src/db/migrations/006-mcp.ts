/**
 * The gateway core (001 plan step 7). `tool_catalog` keeps, per connection, each upstream tool's
 * sticky exposed name and the definition as a harness gets it (sanitised and redacted), so the
 * last good catalog survives an eviction and an upstream outage (24 hours). `client_caps` is what a
 * 2025-era harness declared at `initialize`, remembered per grant for reconnect elicitation.
 * Times in ms.
 */
export const MCP_MIGRATION = `
CREATE TABLE tool_catalog (connection_id TEXT NOT NULL REFERENCES connections (id), upstream_name TEXT NOT NULL,
  exposed_name TEXT NOT NULL, definition_json TEXT NOT NULL, definition_sha256 TEXT NOT NULL,
  fetched_at INTEGER NOT NULL, PRIMARY KEY (connection_id, upstream_name),
  UNIQUE (connection_id, exposed_name));
CREATE TABLE client_caps (grant_id TEXT PRIMARY KEY, protocol_version TEXT NOT NULL,
  url_elicitation INTEGER NOT NULL, updated_at INTEGER NOT NULL);
`;
