// Review round 2, findings A'1 to A'3: the /token wrapper reads a request the way the library does
// (private_key_jwt without client_id, repeated `resource`, a leading `?`) and forwards only what it parsed.
import { afterEach, describe, expect, it, vi } from "vitest";
import type { OAuthHelpers } from "@cloudflare/workers-oauth-provider";
import { handleToken, type TokenDeps } from "../../src/token/handler";
import type { TokenState } from "../../src/token/state";
import { sha256Hex } from "../../src/passkeys/session";
import { ISSUER } from "../helpers";
import { REDIRECT, VERIFIER, approve, base64url, openConsent, type Owner } from "../authorize/helpers";
import { asOwner, errorOf, meta, newGrant, refresh, rows, tokenRequest, type Tokens } from "./helpers";

afterEach(() => vi.restoreAllMocks());

const utf8 = (text: string) => new TextEncoder().encode(text);
const ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

interface Signer {
  clientId: string;
  /** A signed client assertion naming `iss` (the client by default). */
  assertion(iss?: string): Promise<string>;
  /** The outbound requests the gateway made (metadata documents) other than the client's own. */
  strangers: string[];
}

/** A CIMD client that signs with ES256 (private_key_jwt); the metadata fetch is answered here. */
async function signingClient(name: string): Promise<Signer> {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"])) as CryptoKeyPair;
  const raw = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
  const jwk = { kty: raw.kty, crv: raw.crv, x: raw.x, y: raw.y, kid: "k1", use: "sig", alg: "ES256" };
  const clientId = `https://cimd.test/${name}.json`;
  const document = {
    client_id: clientId, client_name: `Signing ${name}`, redirect_uris: [REDIRECT],
    grant_types: ["authorization_code", "refresh_token"], response_types: ["code"],
    token_endpoint_auth_method: "private_key_jwt", jwks: { keys: [jwk] },
  };
  const strangers: string[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const url = input instanceof Request ? input.url : String(input);
    if (url === clientId) return Response.json(document, { headers: { "Cache-Control": "no-store" } });
    strangers.push(url);
    return new Response("not found", { status: 404 });
  });
  return {
    clientId, strangers,
    async assertion(iss = clientId) {
      const now = Math.floor(Date.now() / 1000);
      const head = base64url(utf8(JSON.stringify({ alg: "ES256", kid: "k1" })));
      const claims = base64url(utf8(JSON.stringify({ iss, sub: iss, aud: ISSUER, exp: now + 60, iat: now, jti: crypto.randomUUID() })));
      const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, utf8(`${head}.${claims}`));
      return `${head}.${claims}.${base64url(new Uint8Array(signature))}`;
    },
  };
}

/** A token request authenticated by the client's assertion; `client_id` is in the body only when asked. */
const signed = async (owner: Owner, signer: Signer, params: Record<string, string>, iss?: string, named = false) =>
  tokenRequest(owner, {
    ...(named && { client_id: signer.clientId }),
    ...params, client_assertion_type: ASSERTION_TYPE, client_assertion: await signer.assertion(iss),
  });

async function approvedSigned(owner: Owner, signer: Signer): Promise<string> {
  const { handle } = await openConsent(owner, signer.clientId);
  const { redirectTo } = await (await approve(owner, { handle })).json<{ redirectTo: string }>();
  return new URL(redirectTo).searchParams.get("code") as string;
}

describe("private_key_jwt clients", () => {
  it("[token-pkjwt-cimd] redeems and refreshes a signed CIMD client that names itself only by its assertion", async () => {
    await asOwner(async (owner) => {
      const signer = await signingClient("signed");
      const code = await approvedSigned(owner, signer);
      const redeemed = await signed(owner, signer, {
        grant_type: "authorization_code", code, redirect_uri: REDIRECT, code_verifier: VERIFIER,
      });
      expect([redeemed.status, redeemed.status === 200 ? "" : await redeemed.text()]).toEqual([200, ""]);
      const tokens = await redeemed.json<Tokens>();
      const refreshed = await signed(owner, signer, { grant_type: "refresh_token", refresh_token: tokens.refresh_token });
      expect([refreshed.status, refreshed.status === 200 ? "" : await refreshed.text()]).toEqual([200, ""]);
    });
  });

  it("[token-pkjwt-issuer-mismatch] refuses an assertion whose iss is not the grant's client, with no outbound request", async () => {
    await asOwner(async (owner) => {
      const signer = await signingClient("signed2");
      const code = await approvedSigned(owner, signer);
      const tokens = await (await signed(owner, signer, {
        grant_type: "authorization_code", code, redirect_uri: REDIRECT, code_verifier: VERIFIER,
      }, undefined, true)).json<Tokens>();
      const calls = (globalThis.fetch as unknown as ReturnType<typeof vi.fn>).mock.calls.length;
      const attacker = "https://attacker.test/client.json";
      const response = await signed(owner, signer, { grant_type: "refresh_token", refresh_token: tokens.refresh_token }, attacker);
      expect([response.status, await errorOf(response)]).toEqual([400, "invalid_grant"]);
      expect((globalThis.fetch as unknown as ReturnType<typeof vi.fn>).mock.calls.length).toBe(calls);
      expect(signer.strangers).toEqual([]);
    });
  });
});

const gateway = (owner: Owner) => owner.instance as unknown as { oauthApi(): OAuthHelpers; tokens: TokenState };
const depsFor = (owner: Owner, forward: TokenDeps["forward"], storage: DurableObjectStorage = owner.state.storage): TokenDeps => ({
  storage, oauth: gateway(owner).oauthApi(), state: gateway(owner).tokens, forward,
});
const FORM = { "Content-Type": "application/x-www-form-urlencoded" };
const formRequest = (body: string) => new Request(`${ISSUER}/token`, { method: "POST", headers: FORM, body });
const fakeJwt = (iss: string) =>
  [{ alg: "ES256" }, { iss, sub: iss, aud: ISSUER, exp: Math.floor(Date.now() / 1000) + 60, jti: "j" }]
    .map((part) => base64url(utf8(JSON.stringify(part)))).join(".") + ".c2ln";

describe("the body the wrapper parsed", () => {
  it("[token-parse-differential] forwards only the canonical re-encoding of what it parsed, read the way the library reads", async () => {
    await asOwner(async (owner) => {
      const resource = encodeURIComponent(`${ISSUER}/mcp`);
      const bodies: [string, (client: string, token: string) => string][] = [
        ["plain", (c, t) => `grant_type=refresh_token&client_id=${c}&refresh_token=${t}`],
        ["trailing &", (c, t) => `grant_type=refresh_token&client_id=${c}&refresh_token=${t}&`],
        ["leading &", (c, t) => `&grant_type=refresh_token&client_id=${c}&refresh_token=${t}`],
        ["plus and %20", (c, t) => `grant_type=refresh_token&client_id=${c}&refresh_token=${t}&x=a+b%20c`],
        ["encoded key", (c, t) => `%67rant_type=refresh_token&client_id=${c}&refresh_token=${t}`],
        ["empty ignored value", (c, t) => `grant_type=refresh_token&client_id=${c}&refresh_token=${t}&redirect_uri=`],
        ["leading ? on an ignored key", (c, t) => `?x=1&grant_type=refresh_token&client_id=${c}&refresh_token=${t}`],
        ["question mark inside a key", (c, t) => `grant_type=refresh_token&client_id=${c}&refresh_token=${t}&a?b=1`],
        ["same resource twice", (c, t) => `grant_type=refresh_token&client_id=${c}&refresh_token=${t}&resource=${resource}&resource=${resource}`],
      ];
      for (const [label, make] of bodies) {
        const grant = await newGrant(owner);
        const raw = make(encodeURIComponent(grant.clientId), grant.tokens.refresh_token);
        const libraryReads = [...(await formRequest(raw).formData()).entries()] as [string, string][];
        let forwarded: string | undefined;
        const response = await handleToken(formRequest(raw), depsFor(owner, async (request) => {
          forwarded = await request.text();
          return Response.json({}, { status: 200 });
        }));
        expect([label, response.status]).toEqual([label, 200]);
        expect([label, forwarded]).toEqual([label, new URLSearchParams(libraryReads).toString()]);
        // Read back the way the library reads it: the same pairs.
        expect([label, [...(await formRequest(forwarded as string).formData()).entries()]]).toEqual([label, libraryReads]);
      }
    });
  });

  it("[token-leading-question-mark] never lets a leading ? hide a client assertion's issuer from the grant's client comparison", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const attacker = "https://attacker.test/client.json";
      const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => new Response("not found", { status: 404 }));
      const body = `?client_id=${encodeURIComponent(grant.clientId)}&client_assertion_type=${encodeURIComponent(ASSERTION_TYPE)}`
        + `&client_assertion=${fakeJwt(attacker)}&grant_type=refresh_token&refresh_token=${grant.tokens.refresh_token}`;
      const response = await owner.instance.fetch(formRequest(body));
      expect(response.status).toBe(400);
      expect(spy.mock.calls.map((call) => String(call[0]))).toEqual([]);
      expect(meta(owner, grant.grantId).rotated_at).toBeNull();
    });
  });

  it("[token-bogus-code] refuses a code that is not the grant's before the library looks the client up", async () => {
    await asOwner(async (owner) => {
      const signer = await signingClient("bogus");
      const code = await approvedSigned(owner, signer);
      const grantId = code.split(":")[1] as string;
      const spy = vi.mocked(globalThis.fetch);
      const calls = spy.mock.calls.length;
      const bogus = `owner:${grantId}:${"z".repeat(32)}`;
      const answers = [
        await tokenRequest(owner, { grant_type: "authorization_code", code: bogus, client_id: signer.clientId, redirect_uri: REDIRECT, code_verifier: VERIFIER }),
        await signed(owner, signer, { grant_type: "authorization_code", code: bogus, redirect_uri: REDIRECT, code_verifier: VERIFIER }),
      ];
      expect(await Promise.all(answers.map(async (r) => [r.status, await errorOf(r)]))).toEqual([[400, "invalid_grant"], [400, "invalid_grant"]]);
      expect(spy.mock.calls.length).toBe(calls);
      expect(meta(owner, grantId).revoked_at).toBeNull(); // not the owner's code: the grant is untouched
    });
  });

  it("[token-resource-repeat] lets an identical resource repeat, and refuses a value that differs", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const resource = `${ISSUER}/mcp`;
      const base = `grant_type=refresh_token&client_id=${encodeURIComponent(grant.clientId)}&refresh_token=`;
      const twice = await owner.instance.fetch(formRequest(`${base}${grant.tokens.refresh_token}&resource=${encodeURIComponent(resource)}&resource=${encodeURIComponent(resource)}`));
      expect([twice.status, twice.status === 200 ? "" : await twice.text()]).toEqual([200, ""]);
      const next = await twice.json<Tokens>();
      const differs = await owner.instance.fetch(formRequest(`${base}${next.refresh_token}&resource=${encodeURIComponent(resource)}&resource=${encodeURIComponent("https://other.test/mcp")}`));
      expect([differs.status, await errorOf(differs)]).toEqual([400, "invalid_request"]);
      expect((await refresh(owner, grant.clientId, next.refresh_token)).status).toBe(200); // the refusal spent nothing
    });
  });
});

describe("refresh history", () => {
  it("[token-refresh-point-lookup] reads a constant number of rows however many hashes are retired, and still revokes on reuse", async () => {
    await asOwner(async (owner) => {
      const measure = async (retiredRows: number) => {
        const grant = await newGrant(owner);
        const sql = owner.state.storage.sql;
        for (let i = 0; i < retiredRows; i++) sql.exec("INSERT INTO retired_refresh (grant_id, token_hash, retired_at) VALUES (?, ?, ?)", grant.grantId, `h${i}`, Date.now());
        const cursors: SqlStorageCursor<Record<string, SqlStorageValue>>[] = [];
        const counting = new Proxy(owner.state.storage, {
          get(target, property) {
            if (property === "sql") {
              return { exec: (query: string, ...args: unknown[]) => { const cursor = sql.exec(query, ...args); cursors.push(cursor); return cursor; } };
            }
            const value = Reflect.get(target, property) as unknown;
            return typeof value === "function" ? (value as (...a: unknown[]) => unknown).bind(target) : value;
          },
        });
        const response = await handleToken(
          formRequest(`grant_type=refresh_token&client_id=${encodeURIComponent(grant.clientId)}&refresh_token=${grant.tokens.refresh_token}`),
          depsFor(owner, async () => Response.json({}), counting),
        );
        expect(response.status).toBe(200);
        return cursors.reduce((sum, cursor) => sum + cursor.rowsRead, 0);
      };
      const few = await measure(0);
      const many = await measure(300);
      expect(many).toBeLessThanOrEqual(few + 2);

      // Reuse is still told from a guess.
      const grant = await newGrant(owner);
      const rotated = await refresh(owner, grant.clientId, grant.tokens.refresh_token);
      const second = await rotated.json<Tokens>();
      await refresh(owner, grant.clientId, second.refresh_token);
      rows(owner, "SELECT 1");
      const replay = await refresh(owner, grant.clientId, grant.tokens.refresh_token);
      expect([replay.status, meta(owner, grant.grantId).revoke_reason]).toEqual([400, "refresh_reuse"]);
      void sha256Hex;
    });
  });
});
