/**
 * Adding an OAuth connection (001 plan step 8, ADR-0012): discovery, the registration order, and the
 * record that is saved. The preview runs the same choice and registers nothing.
 */
import { CURRENT_KEK_ID, hasKek, type KekSource } from "../crypto/envelope";
import type { McpState } from "../mcp/state";
import { sealCredential } from "./credentials";
import {
  callbackUri,
  chooseRegistration,
  clientDocumentUrl,
  discover,
  DiscoveryFailed,
  preferredMethod,
  register,
  type Discovered,
  type Registration,
  type TokenAuthMethod,
} from "./register";
import type { NewOAuth } from "./store";

export interface Refusal {
  status: number;
  error: string;
  extra?: Record<string, string>;
}

export interface OAuthRequest {
  clientId: string | null;
  clientSecret: string | null;
}

interface Chosen {
  found: Discovered;
  registration: Registration;
}

/** Asks the upstream about itself (anonymous GETs) and picks the registration; nothing is registered. */
export async function choose(
  state: McpState,
  upstreamUrl: string,
  issuer: URL,
  request: OAuthRequest,
): Promise<Chosen | Refusal> {
  let found: Discovered;
  try {
    found = await discover(upstreamUrl, issuer.hostname, state.anonymous);
  } catch (error) {
    if (error instanceof DiscoveryFailed) return { status: 502, error: "discovery_failed", extra: { reason: error.reason } };
    throw error;
  }
  const registration = chooseRegistration({
    preRegistered: request.clientId !== null,
    cimd: found.cimd,
    dcr: found.registrationEndpoint !== null,
    issuerHttps: issuer.protocol === "https:",
  });
  return registration ? { found, registration } : { status: 400, error: "no_registration" };
}

/** The record to save: registers (DCR) and seals what must stay secret. Needs the KEK when a secret is involved. */
export async function prepare(
  state: McpState,
  keks: KekSource,
  chosen: Chosen,
  request: OAuthRequest,
  issuer: URL,
  connectionId: string,
  label: string,
): Promise<NewOAuth | Refusal> {
  const { found, registration } = chosen;
  const redirectUri = callbackUri(issuer, connectionId);
  const needsKey = request.clientSecret !== null || registration === "dcr";
  if (needsKey && !hasKek(keks, CURRENT_KEK_ID)) return { status: 503, error: "kek_missing", extra: { kekId: CURRENT_KEK_ID } };
  let clientId: string;
  let secret: string | null = null;
  let authMethod: TokenAuthMethod;
  if (registration === "pre") {
    clientId = request.clientId as string;
    secret = request.clientSecret;
    authMethod = secret ? preferredMethod(found.authMethods) : "none";
  } else if (registration === "cimd") {
    clientId = clientDocumentUrl(issuer, connectionId);
    authMethod = "none";
  } else {
    try {
      const registered = await register(found, redirectUri, label, (destination) => state.transport(destination, "token"));
      clientId = registered.clientId;
      secret = registered.clientSecret;
      authMethod = registered.method;
    } catch (error) {
      if (error instanceof DiscoveryFailed) return { status: 502, error: "registration_failed", extra: { reason: error.reason } };
      throw error;
    }
  }
  return {
    issuer: found.issuer,
    authorizationEndpoint: found.authorizationEndpoint,
    tokenEndpoint: found.tokenEndpoint,
    registration,
    clientId,
    clientSecret: secret === null ? null : await sealCredential(keks, connectionId, "client_secret", secret),
    authMethod,
    redirectUri,
    resource: found.resource,
    scope: found.scope,
    issAdvertised: found.issAdvertised,
  };
}
