// ADR-0009: every library internal yugate reads. A library upgrade that changes one fails here.
import { env } from "cloudflare:workers";
import { OAuthProvider, getOAuthApi } from "@cloudflare/workers-oauth-provider";
import { describe, expect, it } from "vitest";
import { migrate } from "../src/db/migrate";
import { SqliteKV } from "../src/db/oauth-kv";
import { providerOptions } from "../src/oauth/provider";
import { MCP_TOKEN_SHAPE } from "../src/oauth/token-shape";
import { ISSUER, inGateway } from "./helpers";

const REDIRECT = "http://127.0.0.1:9999/callback";

async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

interface Tokens { access_token: string; refresh_token: string }
interface StoredGrant {
  metadata: unknown;
  refreshTokenId?: string;
  previousRefreshTokenId?: string;
}

/** Register (DCR), authorize, redeem and refresh once against the real library on the real adapter. */
function flow() {
  return inGateway(crypto.randomUUID(), async (_instance, state) => {
    migrate(state.storage);
    const methods = new Set<string>();
    const kv = new Proxy(new SqliteKV(state.storage.sql), {
      get(target, property) {
        const value = Reflect.get(target, property) as unknown;
        if (typeof value !== "function") return value;
        methods.add(String(property));
        return value.bind(target);
      },
    });
    const libEnv = { ...env, OAUTH_KV: kv };
    const options = providerOptions(ISSUER);
    const provider = new OAuthProvider(options);
    const ctx = { waitUntil() {}, passThroughOnException() {}, props: {} } as unknown as ExecutionContext;
    const call = (path: string, init: RequestInit) => provider.fetch(new Request(ISSUER + path, init), libEnv, ctx);

    const registered = await call("/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_name: "contract", redirect_uris: [REDIRECT], token_endpoint_auth_method: "none" }),
    });
    expect(registered.status).toBe(201);
    const { client_id } = await registered.json<{ client_id: string }>();

    const verifier = "v".repeat(64);
    const challenge = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)))))
      .replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
    const query = new URLSearchParams({
      response_type: "code", client_id, redirect_uri: REDIRECT, scope: "mcp", state: "st",
      code_challenge: challenge, code_challenge_method: "S256", resource: `${ISSUER}/mcp`,
    });
    const api = getOAuthApi(options, libEnv);
    const request = await api.parseAuthRequest(new Request(`${ISSUER}/authorize?${query}`));
    const completed = await api.completeAuthorization({
      request, userId: "owner", scope: ["mcp"], metadata: { grantRef: "ref-1" },
      props: { profileId: "p", grantRef: "ref-1" }, revokeExistingGrants: false,
    });
    const redirect = new URL(completed.redirectTo);
    const code = redirect.searchParams.get("code") ?? "";

    const token = async (body: Record<string, string>) => {
      const response = await call("/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ client_id, ...body }).toString(),
      });
      expect(response.status).toBe(200);
      return response.json<Tokens>();
    };
    const first = await token({ grant_type: "authorization_code", code, redirect_uri: REDIRECT, code_verifier: verifier });
    const grantId = code.split(":")[1] ?? "";
    const grantKey = `grant:owner:${grantId}`;
    const grantAfterCode = (await kv.get(grantKey, { type: "json" })) as StoredGrant | null;
    const second = await token({ grant_type: "refresh_token", refresh_token: first.refresh_token });
    const grantAfterRefresh = (await kv.get(grantKey, { type: "json" })) as StoredGrant | null;
    const tokenKeys = (await kv.list({ prefix: `token:owner:${grantId}:` })).keys.map((k) => k.name);

    return {
      completedKeys: Object.keys(completed), redirect, code, grantId, first, second,
      grantAfterCode, grantAfterRefresh, tokenKeys, methods: [...methods].sort(),
    };
  });
}

describe("workers-oauth-provider contract", () => {
  it("[lib-complete] completeAuthorization returns only redirectTo, with code, state and iss", async () => {
    const { completedKeys, redirect } = await flow();
    expect(completedKeys).toEqual(["redirectTo"]);
    expect(redirect.searchParams.get("state")).toBe("st");
    expect(redirect.searchParams.get("iss")).toBe(ISSUER);
  });

  it("[lib-shape] codes and tokens are owner:<grantId>:<secret>", async () => {
    const { code, grantId, first, second } = await flow();
    for (const value of [code, first.access_token, first.refresh_token, second.access_token, second.refresh_token]) {
      expect(value).toMatch(MCP_TOKEN_SHAPE);
      expect(value.split(":").slice(0, 2)).toEqual(["owner", grantId]);
    }
  });

  it("[lib-grant] the grant is at grant:owner:<grantId> and keeps yugate's metadata", async () => {
    const { grantAfterCode, tokenKeys, grantId, first } = await flow();
    expect(grantAfterCode?.metadata).toEqual({ grantRef: "ref-1" });
    expect(tokenKeys).toContain(`token:owner:${grantId}:${await sha256Hex(first.access_token)}`);
  });

  it("[lib-refresh-ids] refreshTokenId and previousRefreshTokenId are SHA-256 hex of the tokens", async () => {
    const { grantAfterCode, grantAfterRefresh, first, second } = await flow();
    expect(grantAfterCode?.refreshTokenId).toBe(await sha256Hex(first.refresh_token));
    expect(grantAfterRefresh?.refreshTokenId).toBe(await sha256Hex(second.refresh_token));
    expect(grantAfterRefresh?.previousRefreshTokenId).toBe(await sha256Hex(first.refresh_token));
  });

  it("[lib-kv-methods] the library calls only get, put, list and delete on OAUTH_KV", async () => {
    const { methods } = await flow();
    expect(methods.filter((m) => !["get", "put", "list", "delete"].includes(m))).toEqual([]);
  });
});
