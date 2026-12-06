/** Connection records (001 plan, Storage layout). A label never changes once saved. */
import { hasKek, type KekSource, type Sealed } from "../crypto/envelope";
import { addMember } from "../profiles/store";
import { insertCredential } from "./credentials";
import type { Registration, TokenAuthMethod } from "./register";

export type AuthKind = "api_key" | "none" | "oauth";

/** The non-secret OAuth record of a connection (ADR-0012), and the client secret sealed. */
export interface NewOAuth {
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  registration: Registration;
  clientId: string;
  clientSecret: Sealed | null;
  authMethod: TokenAuthMethod;
  redirectUri: string;
  resource: string;
  scope: string | null;
  issAdvertised: boolean;
}

export interface NewConnection {
  id: string;
  label: string;
  url: string;
  auth: AuthKind;
  apiKey: Sealed | null;
  /** The header the key goes in; null or absent for `Authorization: Bearer`. */
  apiKeyHeader?: string | null;
  oauth?: NewOAuth;
  /** Joined at once. An OAuth connection joins none: see `pendingProfileIds`. */
  profileIds: string[];
  /** For an OAuth connection: the profiles it joins when the owner confirms its tools (criterion 6). */
  pendingProfileIds?: string[];
}

/** Saves the connection, its credential and its memberships at once; false when the label is taken. */
export function saveConnection(storage: DurableObjectStorage, connection: NewConnection, now = Date.now()): boolean {
  const { id, label, url, auth, apiKey, apiKeyHeader, oauth, profileIds, pendingProfileIds } = connection;
  const { sql } = storage;
  return storage.transactionSync(() => {
    if (sql.exec("SELECT 1 FROM connections WHERE label = ?", label).toArray().length) return false;
    sql.exec(
      "INSERT INTO connections (id, label, upstream_url, auth_kind, status, generation, trust_ack_at, created_at, api_key_header) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)",
      id,
      label,
      url,
      auth,
      oauth ? "needs_signin" : "ready",
      now,
      now,
      apiKeyHeader ?? null,
    );
    if (oauth) {
      sql.exec(
        `UPDATE connections SET issuer = ?, authorization_endpoint = ?, token_endpoint = ?, registration = ?, oauth_client_id = ?,
          token_auth_method = ?, redirect_uri = ?, resource = ?, oauth_scope = ?, iss_advertised = ? WHERE id = ?`,
        oauth.issuer, oauth.authorizationEndpoint, oauth.tokenEndpoint, oauth.registration, oauth.clientId,
        oauth.authMethod, oauth.redirectUri, oauth.resource, oauth.scope, oauth.issAdvertised ? 1 : 0, id,
      );
      if (oauth.clientSecret) insertCredential(sql, id, "client_secret", oauth.clientSecret, now);
      sql.exec("UPDATE connections SET pending_profiles = ? WHERE id = ?", JSON.stringify(pendingProfileIds ?? []), id);
    }
    if (apiKey) insertCredential(sql, id, "api_key", apiKey, now);
    for (const profile of profileIds) addMember(sql, profile, id);
    return true;
  });
}

type Row = { id: string; label: string; upstream_url: string; auth_kind: string; status: string; api_key_header: string | null };

/** What the owner may see: never a credential. A connection whose KEK is gone says which. */
export function listConnections(sql: SqlStorage, keks: KekSource) {
  return sql
    .exec<Row>("SELECT id, label, upstream_url, auth_kind, status, api_key_header FROM connections ORDER BY label")
    .toArray()
    .map((row) => {
      const profiles = sql
        .exec<{ name: string }>(
          "SELECT name FROM profiles JOIN profile_connections ON profile_id = id WHERE connection_id = ? ORDER BY name",
          row.id,
        )
        .toArray()
        .map((p) => p.name);
      const missingKek = sql
        .exec<{ kek_id: string }>("SELECT DISTINCT kek_id FROM credentials WHERE connection_id = ?", row.id)
        .toArray()
        .map((c) => c.kek_id)
        .find((kekId) => !hasKek(keks, kekId));
      return {
        label: row.label,
        url: row.upstream_url,
        auth: row.auth_kind,
        status: missingKek ? "key_missing" : row.status,
        profiles,
        ...(row.api_key_header && { apiKeyHeader: row.api_key_header }),
        ...(missingKek && { missingKek }),
      };
    });
}
