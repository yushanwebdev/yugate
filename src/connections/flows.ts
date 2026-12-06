/**
 * Signing in to an OAuth upstream (001 plan step 8, ADR-0012, R-G6, R-G7). A flow is one
 * authorization in progress. It starts after a passkey check on a ticket's page, which sets a flow
 * cookie; it ends at the callback of its own connection, which accepts only the browser that
 * started it, its own `state` once, its own generation and the issuer it recorded.
 */
import { exchangeAuthorization, startAuthorization } from "@modelcontextprotocol/client";
import { CURRENT_KEK_ID, KekMissing, open, seal, type KekSource, type Sealed } from "../crypto/envelope";
import { EgressError } from "../egress/error";
import { log, logError } from "../log/logger";
import type { McpState } from "../mcp/state";
import { randomToken, readCookie, sha256Hex } from "../passkeys/session";
import { insertCredential, readCredential, sealCredential } from "./credentials";
import { oauthConnection, type OAuthConnection } from "./oauth";
import { clientInformation, metadataFor, TOKEN } from "./oauth-credentials";
import { claimTicket } from "./tickets";

export const FLOW_COOKIE = "__Host-yg_f";
/** A flow lasts as long as the owner may take at the upstream's page. */
export const FLOW_MS = 10 * 60_000;
const CODE_OR_STATE = /^[\x21-\x7e]{1,2048}$/;
const FLOW_SECRET = /^[A-Za-z0-9_-]{43}$/;

export interface FlowDeps {
  storage: DurableObjectStorage;
  keks: KekSource;
  state: McpState;
}

export interface Started {
  /** The upstream's authorization URL the browser goes to. */
  redirectTo: string;
  /** The value of the flow cookie. */
  cookie: string;
}

/**
 * After a good passkey assertion for `ticketHash`: spends the ticket and starts the authorization.
 * Null when the ticket cannot start one (spent, expired, or the connection has moved on).
 */
export async function startFlow({ storage, keks, state: _state }: FlowDeps, ticketHash: string, now = Date.now()): Promise<Started | null> {
  void _state;
  const { sql } = storage;
  const ticket = claimTicket(sql, ticketHash, now);
  if (!ticket) return null;
  const connection = oauthConnection(sql, ticket.connectionId);
  if (!connection || connection.generation !== ticket.generation) return null;
  const state = randomToken();
  const cookie = randomToken();
  const { authorizationUrl, codeVerifier } = await startAuthorization(connection.issuer, {
    metadata: metadataFor(connection),
    clientInformation: { client_id: connection.clientId },
    redirectUrl: connection.redirectUri,
    state,
    ...(connection.scope ? { scope: connection.scope } : {}),
    ...(connection.resource ? { resource: connection.resource } : {}),
  });
  const sealed = await seal(keks, CURRENT_KEK_ID, connection.id, "pkce_verifier", codeVerifier);
  const stateHash = await sha256Hex(state);
  const cookieHash = await sha256Hex(cookie);
  const saved = storage.transactionSync(() => {
    // The connection may have been signed in again while the verifier was being made.
    const [row] = sql.exec<{ generation: number }>("SELECT generation FROM connections WHERE id = ?", connection.id).toArray();
    if (row?.generation !== connection.generation) return false;
    sql.exec("DELETE FROM upstream_flows WHERE expires_at <= ?", now - 60 * 60_000);
    sql.exec(
      `INSERT INTO upstream_flows (state_hash, connection_id, generation, purpose, grant_id, issuer, token_endpoint, oauth_client_id,
        redirect_uri, resource, kek_id, dek_iv, wrapped_dek, verifier_iv, verifier_ct, browser_cookie_hash, expires_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      stateHash, connection.id, connection.generation, ticket.purpose, ticket.grantId, connection.issuer, connection.tokenEndpoint,
      connection.clientId, connection.redirectUri, connection.resource, sealed.kekId, sealed.dekIv, sealed.wrappedDek, sealed.iv,
      sealed.ciphertext, cookieHash, now + FLOW_MS,
    );
    return true;
  });
  return saved ? { redirectTo: authorizationUrl.href, cookie } : null;
}

type FlowRow = {
  state_hash: string;
  connection_id: string;
  generation: number;
  issuer: string;
  token_endpoint: string;
  oauth_client_id: string;
  redirect_uri: string;
  resource: string | null;
  kek_id: string | null;
  dek_iv: ArrayBuffer | null;
  wrapped_dek: ArrayBuffer | null;
  verifier_iv: ArrayBuffer | null;
  verifier_ct: ArrayBuffer | null;
  browser_cookie_hash: string;
  expires_at: number;
  used_at: number | null;
};

export type Finished = { ok: true; label: string } | { ok: false; code: string };
const refuse = (code: string): Finished => ({ ok: false, code });

/**
 * Takes the flow of this callback, if it is the right one, and spends it: the verifier is read and
 * wiped in one synchronous step, so a second callback finds nothing to redeem. A callback that is not
 * from the browser that started the flow, or not for this connection, spends nothing.
 */
function takeFlow(
  sql: SqlStorage,
  connectionId: string,
  stateHash: string,
  cookieHash: string,
  now: number,
): { flow: FlowRow; code?: undefined } | { flow?: undefined; code: string } {
  const [flow] = sql
    .exec<FlowRow & Record<string, SqlStorageValue>>("SELECT * FROM upstream_flows WHERE state_hash = ?", stateHash)
    .toArray();
  if (!flow || flow.connection_id !== connectionId || flow.browser_cookie_hash !== cookieHash) return { code: "unknown_flow" };
  if (flow.used_at !== null || flow.expires_at <= now) return { code: "flow_spent" };
  const claimed = sql
    .exec(
      `UPDATE upstream_flows SET used_at = ?, kek_id = NULL, dek_iv = NULL, wrapped_dek = NULL, verifier_iv = NULL, verifier_ct = NULL
        WHERE state_hash = ? AND used_at IS NULL RETURNING state_hash`,
      now,
      stateHash,
    )
    .toArray();
  return claimed.length ? { flow } : { code: "flow_spent" };
}

const asSealed = (flow: FlowRow): Sealed | null =>
  flow.kek_id && flow.dek_iv && flow.wrapped_dek && flow.verifier_iv && flow.verifier_ct
    ? {
        kekId: flow.kek_id,
        dekIv: new Uint8Array(flow.dek_iv),
        wrappedDek: new Uint8Array(flow.wrapped_dek),
        iv: new Uint8Array(flow.verifier_iv),
        ciphertext: new Uint8Array(flow.verifier_ct),
      }
    : null;

/** Handles one callback request. Every refusal is the same page; the reason goes to the log as a code only. */
export async function finishFlow(deps: FlowDeps, request: Request, connectionId: string, now = Date.now()): Promise<Finished> {
  const { storage, keks, state } = deps;
  const { sql } = storage;
  const query = new URL(request.url).searchParams;
  const stateParam = query.get("state");
  const cookie = readCookie(request, FLOW_COOKIE);
  if (cookie === undefined || !FLOW_SECRET.test(cookie)) return refuse("no_cookie");
  if (stateParam === null || !FLOW_SECRET.test(stateParam)) return refuse("bad_state");
  const taken = takeFlow(sql, connectionId, await sha256Hex(stateParam), await sha256Hex(cookie), now);
  const { flow } = taken;
  if (!flow) return refuse(taken.code);
  // The sealed verifier of this flow is already wiped from the table; what was read stays in `flow`.
  const connection = oauthConnection(sql, connectionId);
  if (!connection || connection.generation !== flow.generation) return refuse("stale_generation");
  if (flow.issuer !== connection.issuer || flow.token_endpoint !== connection.tokenEndpoint || flow.oauth_client_id !== connection.clientId || flow.redirect_uri !== connection.redirectUri) {
    return refuse("flow_mismatch");
  }
  const iss = query.get("iss");
  if (query.has("error")) return refuse("upstream_error");
  // RFC 9207: required when the upstream advertises it, and equal to the recorded issuer whenever it is there.
  if (iss === null ? connection.issAdvertised : iss !== flow.issuer) return refuse(iss === null ? "iss_missing" : "iss_mismatch");
  const code = query.get("code");
  if (!code || !CODE_OR_STATE.test(code)) return refuse("no_code");
  const sealed = asSealed(flow);
  if (!sealed) return refuse("no_verifier");

  let tokens;
  try {
    const verifier = await open(keks, connection.id, "pkce_verifier", sealed);
    const secret = await readCredential(sql, keks, connection.id, "client_secret");
    tokens = await exchangeAuthorization(flow.issuer, {
      metadata: metadataFor(connection),
      clientInformation: clientInformation(connection, secret),
      authorizationCode: code,
      codeVerifier: verifier,
      redirectUri: flow.redirect_uri,
      ...(flow.resource ? { resource: flow.resource } : {}),
      ...(iss !== null ? { iss } : {}),
      // The recorded token endpoint, credentialed: a redirect is an error and nothing follows it.
      fetchFn: state.transport({ url: flow.token_endpoint }, "token"),
    });
  } catch (error) {
    logError(error, { code: error instanceof EgressError ? `egress_${error.code}`.replace(/[^a-z0-9_]/g, "_") : error instanceof KekMissing ? "kek_missing" : "exchange_failed" });
    return refuse("exchange_failed");
  }
  const access = tokens.access_token;
  const refresh = tokens.refresh_token ?? null;
  if (!TOKEN.test(access) || (refresh !== null && !TOKEN.test(refresh)) || String(tokens.token_type).toLowerCase() !== "bearer") {
    return refuse("bad_token");
  }
  const expiresAt = typeof tokens.expires_in === "number" && tokens.expires_in > 0 ? now + tokens.expires_in * 1000 : null;
  const sealedAccess = await sealCredential(keks, connection.id, "access_token", access);
  const sealedRefresh = refresh === null ? null : await sealCredential(keks, connection.id, "refresh_token", refresh);

  // Compare-and-set on the generation: the sign-in lands only if nothing signed the connection in meanwhile.
  const written = storage.transactionSync(() => {
    const bumped = sql
      .exec("UPDATE connections SET generation = generation + 1, status = 'ready' WHERE id = ? AND generation = ? RETURNING generation", connection.id, flow.generation)
      .toArray();
    if (!bumped.length) return false;
    sql.exec("DELETE FROM credentials WHERE connection_id = ? AND kind IN ('access_token', 'refresh_token')", connection.id);
    insertCredential(sql, connection.id, "access_token", sealedAccess, now, expiresAt);
    if (sealedRefresh) insertCredential(sql, connection.id, "refresh_token", sealedRefresh, now);
    // The client secret stays; every credential row carries the generation it belongs to.
    sql.exec("UPDATE credentials SET generation = ? WHERE connection_id = ?", flow.generation + 1, connection.id);
    return true;
  });
  if (!written) return refuse("stale_generation");
  log("upstream", { code: "signed_in", connection: connection.label });
  return { ok: true, label: connection.label };
}

export type { OAuthConnection };
