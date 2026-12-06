/** The OAuth facts of a connection, as stored on `connections` (non-secret; ADR-0012). */
import type { Registration, TokenAuthMethod } from "./register";

export interface OAuthConnection {
  id: string;
  label: string;
  url: string;
  generation: number;
  status: string;
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  registration: Registration;
  clientId: string;
  authMethod: TokenAuthMethod;
  redirectUri: string;
  resource: string | null;
  scope: string | null;
  issAdvertised: boolean;
}

type Row = {
  id: string;
  label: string;
  upstream_url: string;
  generation: number;
  status: string;
  issuer: string | null;
  authorization_endpoint: string | null;
  token_endpoint: string | null;
  registration: Registration | null;
  oauth_client_id: string | null;
  token_auth_method: TokenAuthMethod | null;
  redirect_uri: string | null;
  resource: string | null;
  oauth_scope: string | null;
  iss_advertised: number;
};

/** The connection if it signs in with OAuth and its OAuth record is whole; otherwise null. */
export function oauthConnection(sql: SqlStorage, id: string): OAuthConnection | null {
  const [row] = sql
    .exec<Row & Record<string, SqlStorageValue>>(
      `SELECT id, label, upstream_url, generation, status, issuer, authorization_endpoint, token_endpoint, registration,
        oauth_client_id, token_auth_method, redirect_uri, resource, oauth_scope, iss_advertised
        FROM connections WHERE id = ? AND auth_kind = 'oauth'`,
      id,
    )
    .toArray();
  if (!row || !row.issuer || !row.authorization_endpoint || !row.token_endpoint || !row.registration || !row.oauth_client_id || !row.redirect_uri) {
    return null;
  }
  return {
    id: row.id,
    label: row.label,
    url: row.upstream_url,
    generation: row.generation,
    status: row.status,
    issuer: row.issuer,
    authorizationEndpoint: row.authorization_endpoint,
    tokenEndpoint: row.token_endpoint,
    registration: row.registration,
    clientId: row.oauth_client_id,
    authMethod: row.token_auth_method ?? "none",
    redirectUri: row.redirect_uri,
    resource: row.resource,
    scope: row.oauth_scope,
    issAdvertised: row.iss_advertised === 1,
  };
}
