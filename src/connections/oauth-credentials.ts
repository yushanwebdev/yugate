/**
 * The credential of an OAuth connection behind `src/mcp/credentials.ts` (001 plan step 8, ADR-0012):
 * the access token as a Bearer, refreshed before it expires and after the upstream refuses it.
 * One refresh at a time per (connection, generation); a refresh happens only if the token that failed
 * is still the stored one; the new tokens are written only if the generation is unchanged, so a
 * refresh that finishes after a re-sign-in is discarded. `invalid_grant` ends the sign-in.
 */
import { OAuthError, OAuthErrorCode, refreshAuthorization } from "@modelcontextprotocol/client";
import { KekMissing, type KekSource } from "../crypto/envelope";
import { logError } from "../log/logger";
import { Unavailable, storedCredentials, type Acquired, type CredentialProvider } from "../mcp/credentials";
import type { ConnectionInfo } from "../mcp/connections";
import type { McpState } from "../mcp/state";
import { insertCredential, readCredential, sealCredential } from "./credentials";
import { oauthConnection, type OAuthConnection } from "./oauth";
import { metadataOf } from "./register";

/** A token that expires within this long is refreshed before it is used. */
export const REFRESH_MARGIN_MS = 60_000;
/** What a header can carry: printable ASCII with no space. */
export const TOKEN = /^[\x21-\x7e]{1,8192}$/;

type Deps = { sql: SqlStorage; keks: KekSource };

/** What the SDK's token helpers call a client: the ID, and the secret when it has one. */
export const clientInformation = (connection: OAuthConnection, secret: string | null) => ({
  client_id: connection.clientId,
  ...(secret === null ? {} : { client_secret: secret }),
});

export const metadataFor = (connection: OAuthConnection) =>
  metadataOf({
    issuer: connection.issuer,
    authorizationEndpoint: connection.authorizationEndpoint,
    tokenEndpoint: connection.tokenEndpoint,
    authMethod: connection.authMethod,
    issAdvertised: connection.issAdvertised,
  });

const generationOf = (sql: SqlStorage, id: string): number | null =>
  sql.exec<{ generation: number }>("SELECT generation FROM connections WHERE id = ?", id).toArray()[0]?.generation ?? null;

/** Ends a sign-in the upstream refused for good, unless the connection was signed in again meanwhile. */
export function markNeedsSignin(sql: SqlStorage, id: string, generation: number): void {
  sql.exec("UPDATE connections SET status = 'needs_signin' WHERE id = ? AND generation = ? AND status = 'ready'", id, generation);
}

/** Replaces the tokens only if the connection is still at `generation`; false when it is not. */
export function storeRefreshed(
  storage: DurableObjectStorage,
  id: string,
  generation: number,
  tokens: { access: Awaited<ReturnType<typeof sealCredential>>; refresh: Awaited<ReturnType<typeof sealCredential>>; expiresAt: number | null },
  now = Date.now(),
): boolean {
  return storage.transactionSync(() => {
    const [row] = storage.sql
      .exec<{ generation: number; status: string }>("SELECT generation, status FROM connections WHERE id = ?", id)
      .toArray();
    if (!row || row.generation !== generation || row.status !== "ready") return false;
    insertCredential(storage.sql, id, "access_token", tokens.access, now, tokens.expiresAt);
    insertCredential(storage.sql, id, "refresh_token", tokens.refresh, now);
    return true;
  });
}

interface Stored {
  access: string | null;
  refresh: string | null;
  secret: string | null;
  expiresAt: number | null;
}

async function readStored(sql: SqlStorage, keks: KekSource, id: string): Promise<Stored> {
  const expiry = sql
    .exec<{ expires_at: number | null }>("SELECT expires_at FROM credentials WHERE connection_id = ? AND kind = 'access_token'", id)
    .toArray()[0]?.expires_at;
  return {
    access: await readCredential(sql, keks, id, "access_token"),
    refresh: await readCredential(sql, keks, id, "refresh_token"),
    secret: await readCredential(sql, keks, id, "client_secret"),
    expiresAt: expiry ?? null,
  };
}

const acquiredFrom = (connection: OAuthConnection, stored: Stored): Acquired => ({
  generation: connection.generation,
  headers: { Authorization: `Bearer ${stored.access}` },
  secrets: [stored.access, stored.refresh, stored.secret].filter((s): s is string => !!s),
});

async function refreshNow(
  state: McpState,
  { sql, keks }: Deps,
  storage: DurableObjectStorage,
  connection: ConnectionInfo,
  rejected: Acquired,
): Promise<Acquired | null> {
  const info = oauthConnection(sql, connection.id);
  // The connection was signed in again, or removed, since the call began: nothing to refresh for it.
  if (!info || info.generation !== connection.generation) return null;
  if (info.status !== "ready") throw new Unavailable(info.label, "needs_signin");
  let stored: Stored;
  try {
    stored = await readStored(sql, keks, info.id);
  } catch (error) {
    if (error instanceof KekMissing) throw new Unavailable(info.label, "key_missing", error.kekId);
    throw error;
  }
  if (generationOf(sql, info.id) !== info.generation) return null;
  if (!stored.access) throw new Unavailable(info.label, "needs_signin");
  // Another caller already replaced the token that failed: use the stored one, ask the upstream nothing.
  if (`Bearer ${stored.access}` !== rejected.headers.Authorization) return acquiredFrom(info, stored);
  if (!stored.refresh) {
    markNeedsSignin(sql, info.id, info.generation);
    throw new Unavailable(info.label, "needs_signin");
  }
  let tokens;
  try {
    tokens = await refreshAuthorization(info.issuer, {
      metadata: metadataFor(info),
      clientInformation: clientInformation(info, stored.secret),
      refreshToken: stored.refresh,
      ...(info.resource ? { resource: info.resource } : {}),
      fetchFn: state.transport({ url: info.tokenEndpoint }, "token"),
    });
  } catch (error) {
    if (error instanceof OAuthError && error.code === OAuthErrorCode.InvalidGrant) {
      markNeedsSignin(sql, info.id, info.generation);
      throw new Unavailable(info.label, "needs_signin");
    }
    // Anything else (a redirect, a refusal by the egress guard, a failing upstream) is not the end of the sign-in.
    throw error;
  }
  const access = tokens.access_token;
  const refresh = tokens.refresh_token ?? stored.refresh;
  if (!TOKEN.test(access) || !TOKEN.test(refresh) || String(tokens.token_type).toLowerCase() !== "bearer") {
    throw new Error("the token endpoint answered with a token that cannot be used");
  }
  const expiresAt = typeof tokens.expires_in === "number" && tokens.expires_in > 0 ? Date.now() + tokens.expires_in * 1000 : null;
  const sealed = { access: await sealCredential(keks, info.id, "access_token", access), refresh: await sealCredential(keks, info.id, "refresh_token", refresh), expiresAt };
  // Compare-and-set on the generation: a refresh that lost to a re-sign-in changes nothing.
  if (!storeRefreshed(storage, info.id, info.generation, sealed)) return null;
  return acquiredFrom(info, { access, refresh, secret: stored.secret, expiresAt });
}

/** The provider the object uses: OAuth connections as above, everything else as stored. */
export function oauthCredentials(state: McpState): CredentialProvider {
  const owner = () => {
    // The object's storage, for the one transaction that writes. Set by the object at construction.
    const storage = state.storage;
    if (!storage) throw new Error("credentials used outside the object");
    return storage;
  };
  const refresh: NonNullable<CredentialProvider["refresh"]> = (deps, connection, rejected) => {
    const key = `${connection.id}:${connection.generation}`;
    const running = state.refreshing.get(key);
    if (running) return running;
    const work = refreshNow(state, deps, owner(), connection, rejected).finally(() => {
      if (state.refreshing.get(key) === work) state.refreshing.delete(key);
    });
    state.refreshing.set(key, work);
    return work;
  };
  return {
    refresh,
    async acquire(deps, connection, signal) {
      const acquired = await storedCredentials.acquire(deps, connection, signal);
      if (connection.kind !== "oauth") return acquired;
      const expiresAt = deps.sql
        .exec<{ expires_at: number | null }>("SELECT expires_at FROM credentials WHERE connection_id = ? AND kind = 'access_token'", connection.id)
        .toArray()[0]?.expires_at;
      if (expiresAt === null || expiresAt === undefined || expiresAt - Date.now() > REFRESH_MARGIN_MS) return acquired;
      try {
        return (await refresh(deps, connection, acquired)) ?? acquired;
      } catch (error) {
        if (error instanceof Unavailable) throw error;
        // The token may still be good for a moment; the call finds out.
        logError(error, { code: "refresh_failed" });
        return acquired;
      }
    },
  };
}
