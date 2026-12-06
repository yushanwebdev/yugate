/**
 * Becoming a client of an OAuth upstream (001 plan step 8, ADR-0012): discovery through the SDK
 * client's OAuth helpers with the anonymous egress policy, and the registration order
 * pre-registered client, then yugate's per-connection Client ID Metadata Document, then Dynamic
 * Client Registration with the per-connection callback, then an error. Nothing here is secret
 * except what a registration answers with, which the caller seals.
 */
import {
  checkResourceAllowed,
  discoverOAuthServerInfo,
  registerClient,
  type AuthorizationServerMetadata,
  type OAuthClientInformationFull,
} from "@modelcontextprotocol/client";
import { EgressError } from "../egress/error";
import type { Destination } from "../egress/guard";
import { checkUrl } from "../egress/url";

export type Registration = "pre" | "cimd" | "dcr";
export type TokenAuthMethod = "client_secret_basic" | "client_secret_post" | "none";

/** The first of the order that is possible, or null. A CIMD client ID must be served over HTTPS. */
export function chooseRegistration(options: {
  preRegistered: boolean;
  cimd: boolean;
  dcr: boolean;
  issuerHttps: boolean;
}): Registration | null {
  if (options.preRegistered) return "pre";
  if (options.cimd && options.issuerHttps) return "cimd";
  return options.dcr ? "dcr" : null;
}

export class DiscoveryFailed extends Error {
  override name = "DiscoveryFailed";
  constructor(readonly reason: string) {
    super(reason);
  }
}

/** What an upstream says about itself that a sign-in needs; all of it is public. */
export interface Discovered {
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  registrationEndpoint: string | null;
  /** The upstream sends `iss` in authorization responses (RFC 9207), so a callback must carry it. */
  issAdvertised: boolean;
  cimd: boolean;
  /** The RFC 8707 resource indicator, as the protected resource names itself. */
  resource: string;
  scope: string | null;
  authMethods: string[];
}

const isHttps = (value: string) => URL.canParse(value) && new URL(value).protocol === "https:" && !new URL(value).username;

/**
 * Finds the upstream's authorization server. `fetchFn` is the anonymous policy: GET only, no
 * credential, every hop checked. An endpoint yugate would send a credential or a body to must pass the
 * same URL rules as an upstream URL (HTTPS, port 443, no IP literal); the browser-only authorization
 * endpoint must at least be HTTPS.
 */
export async function discover(upstreamUrl: string, ownHost: string, fetchFn: typeof fetch): Promise<Discovered> {
  let info;
  try {
    info = await discoverOAuthServerInfo(upstreamUrl, { fetchFn });
  } catch (error) {
    throw new DiscoveryFailed(error instanceof EgressError ? error.code : "metadata");
  }
  const meta = info.authorizationServerMetadata as AuthorizationServerMetadata | undefined;
  if (!meta) throw new DiscoveryFailed("no_metadata");
  const resourceMetadata = info.resourceMetadata;
  const resource = resourceMetadata?.resource ?? upstreamUrl;
  if (!checkResourceAllowed({ requestedResource: upstreamUrl, configuredResource: resource })) throw new DiscoveryFailed("resource");
  const issuer = String(meta.issuer);
  const authorizationEndpoint = String(meta.authorization_endpoint ?? "");
  const tokenEndpoint = String(meta.token_endpoint ?? "");
  const registration = typeof meta.registration_endpoint === "string" ? meta.registration_endpoint : null;
  if (!isHttps(issuer) || !isHttps(authorizationEndpoint)) throw new DiscoveryFailed("endpoint");
  try {
    checkUrl(new URL(tokenEndpoint), ownHost);
    if (registration !== null) checkUrl(new URL(registration), ownHost);
  } catch (error) {
    throw new DiscoveryFailed(error instanceof EgressError ? error.code : "endpoint");
  }
  if (!(meta.code_challenge_methods_supported ?? []).includes("S256")) throw new DiscoveryFailed("no_pkce");
  const scopes = resourceMetadata?.scopes_supported;
  return {
    issuer,
    authorizationEndpoint,
    tokenEndpoint,
    registrationEndpoint: registration,
    issAdvertised: (meta as { authorization_response_iss_parameter_supported?: boolean }).authorization_response_iss_parameter_supported === true,
    cimd: (meta as { client_id_metadata_document_supported?: boolean }).client_id_metadata_document_supported === true,
    resource,
    scope: Array.isArray(scopes) && scopes.length ? scopes.join(" ") : null,
    authMethods: meta.token_endpoint_auth_methods_supported ?? ["client_secret_basic"],
  };
}

/** The AS metadata a stored connection stands for, in the shape the SDK's helpers take. */
export function metadataOf(connection: {
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  authMethod: string;
  issAdvertised: boolean;
  registrationEndpoint?: string | null;
}): AuthorizationServerMetadata {
  return {
    issuer: connection.issuer,
    authorization_endpoint: connection.authorizationEndpoint,
    token_endpoint: connection.tokenEndpoint,
    ...(connection.registrationEndpoint ? { registration_endpoint: connection.registrationEndpoint } : {}),
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: [connection.authMethod],
    ...(connection.issAdvertised ? { authorization_response_iss_parameter_supported: true } : {}),
  } as AuthorizationServerMetadata;
}

/** The callback of one connection: the redirect URI registered upstream. */
export const callbackUri = (issuer: URL, connectionId: string) => `${issuer.origin}/connections/callback/${connectionId}`;
/** The Client ID Metadata Document yugate serves for one connection. */
export const clientDocumentUrl = (issuer: URL, connectionId: string) => `${issuer.origin}/oauth/client/${connectionId}.json`;

/** The document an upstream fetches to learn who yugate is as a client of this one connection. */
export const clientDocument = (issuer: URL, connectionId: string, label: string) => ({
  client_id: clientDocumentUrl(issuer, connectionId),
  client_name: `yugate (${label})`,
  redirect_uris: [callbackUri(issuer, connectionId)],
  grant_types: ["authorization_code", "refresh_token"],
  response_types: ["code"],
  token_endpoint_auth_method: "none",
});

/** The client authentication to ask for at registration: the strongest the upstream takes. */
export function preferredMethod(supported: string[]): TokenAuthMethod {
  for (const method of ["client_secret_basic", "client_secret_post"] as const) if (supported.includes(method)) return method;
  return "none";
}

/**
 * Dynamic Client Registration with this connection's own callback. `send` is a credentialed fetch
 * to the registration endpoint only: a POST must not take the anonymous path.
 */
export async function register(
  found: Discovered,
  redirectUri: string,
  label: string,
  send: (destination: Destination) => typeof fetch,
): Promise<{ clientId: string; clientSecret: string | null; method: TokenAuthMethod }> {
  const endpoint = found.registrationEndpoint as string;
  const method = preferredMethod(found.authMethods);
  let client: OAuthClientInformationFull;
  try {
    client = await registerClient(found.issuer, {
      metadata: metadataOf({
        issuer: found.issuer, authorizationEndpoint: found.authorizationEndpoint, tokenEndpoint: found.tokenEndpoint,
        authMethod: method, issAdvertised: found.issAdvertised, registrationEndpoint: endpoint,
      }),
      clientMetadata: {
        client_name: `yugate (${label})`,
        redirect_uris: [redirectUri],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: method,
        ...(found.scope ? { scope: found.scope } : {}),
      },
      fetchFn: send({ url: endpoint }),
    });
  } catch (error) {
    throw new DiscoveryFailed(error instanceof EgressError ? error.code : "registration");
  }
  const secret = typeof client.client_secret === "string" && client.client_secret ? client.client_secret : null;
  const granted = (client.token_endpoint_auth_method ?? method) as TokenAuthMethod;
  return { clientId: client.client_id, clientSecret: secret, method: secret ? (granted === "none" ? "client_secret_basic" : granted) : "none" };
}
