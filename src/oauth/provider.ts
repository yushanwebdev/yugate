import type { OAuthProviderOptions } from "@cloudflare/workers-oauth-provider";
import type { Env } from "../env";
import { log } from "../log/logger";
import { mcpHandler } from "../mcp/handler";
import { pagesHandler } from "../pages";
import { SCOPE } from "./scope";

/** workers-oauth-provider as yugate mounts it; `env.OAUTH_KV` is the SQLite adapter (ADR-0001). */
export function providerOptions(issuer: string): OAuthProviderOptions<Env> {
  return {
    apiRoute: `${issuer}/mcp`,
    apiHandler: mcpHandler,
    defaultHandler: pagesHandler,
    authorizeEndpoint: `${issuer}/authorize`,
    tokenEndpoint: `${issuer}/token`,
    clientRegistrationEndpoint: `${issuer}/register`,
    scopesSupported: [SCOPE],
    requiredScopes: [SCOPE],
    resourceMetadata: { resource: `${issuer}/mcp`, authorization_servers: [issuer] },
    clientIdMetadataDocumentEnabled: true,
    accessTokenTTL: 60 * 60,
    refreshTokenIdleTTL: 30 * 24 * 60 * 60,
    onError: ({ status, code }) => log("oauth_error", { status, code }),
  };
}
