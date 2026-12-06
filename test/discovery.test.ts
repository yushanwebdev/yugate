// Criterion 1: from the URL alone a harness finds the authorization server.
import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { ISSUER } from "./helpers";

describe("discovery", () => {
  it("[discovery-prm] serves Protected Resource Metadata for <issuer>/mcp", async () => {
    const response = await SELF.fetch(`${ISSUER}/.well-known/oauth-protected-resource/mcp`);
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      resource: `${ISSUER}/mcp`,
      authorization_servers: [ISSUER],
      scopes_supported: ["mcp"],
      bearer_methods_supported: ["header"],
    });
  });

  it("[discovery-as] serves authorization server metadata with S256 only and iss support", async () => {
    const response = await SELF.fetch(`${ISSUER}/.well-known/oauth-authorization-server`);
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      issuer: ISSUER,
      authorization_endpoint: `${ISSUER}/authorize`,
      token_endpoint: `${ISSUER}/token`,
      registration_endpoint: `${ISSUER}/register`,
      scopes_supported: ["mcp"],
      response_types_supported: ["code"],
      code_challenge_methods_supported: ["S256"],
      authorization_response_iss_parameter_supported: true,
      client_id_metadata_document_supported: true,
    });
  });
});
