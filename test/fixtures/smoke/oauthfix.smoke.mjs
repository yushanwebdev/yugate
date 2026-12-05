// The OAuth fixture, driven by the SDK's own OAuth client helpers (an outside check of its shape).
/* global fetch */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { request as httpsRequest } from "node:https";
import { after, before, beforeEach, test } from "node:test";
import { URL, URLSearchParams } from "node:url";
import {
  discoverAuthorizationServerMetadata,
  discoverOAuthProtectedResourceMetadata,
  exchangeAuthorization,
  refreshAuthorization,
  registerClient,
  startAuthorization,
} from "@modelcontextprotocol/client";
import { makeCanaries } from "../lib/canaries.mjs";
import { throwawayTls } from "../lib/tls.mjs";
import { ISSUER, startOauthfix } from "../oauthfix.mjs";
import { connect, control, requests } from "./helpers.mjs";

const canaries = makeCanaries();
const redirectUri = "http://127.0.0.1:8787/connections/callback/c1";
let fixture;
let metadata;

/** The SDK asks for https://oauthfix.test; send it to the fixture, as the egress guard's mapping does. */
const fetchFn = (input, init) => fetch(String(input).replace(ISSUER, fixture.url), { ...init, redirect: "manual" });

before(async () => {
  let tls;
  try {
    tls = throwawayTls("oauthfix.test");
  } catch {
    tls = undefined;
  }
  fixture = await startOauthfix({ canaries, tls });
  metadata = await discoverAuthorizationServerMetadata(ISSUER, { fetchFn });
});
beforeEach(() => control(fixture, "POST", "/reset"));
after(() => fixture?.close());

const register = () =>
  registerClient(ISSUER, {
    metadata,
    fetchFn,
    clientMetadata: { redirect_uris: [redirectUri], client_name: "smoke", token_endpoint_auth_method: "none" },
  });

async function signIn(account, client) {
  await control(fixture, "POST", "/config", { autoApprove: account });
  const { authorizationUrl, codeVerifier } = await startAuthorization(ISSUER, {
    metadata,
    clientInformation: client,
    redirectUrl: redirectUri,
    state: "s1",
    resource: new URL(`${ISSUER}/mcp`),
  });
  const response = await fetchFn(authorizationUrl);
  assert.equal(response.status, 302);
  const back = new URL(response.headers.get("location"));
  assert.equal(back.origin + back.pathname, redirectUri);
  assert.equal(back.searchParams.get("state"), "s1");
  return { back, codeVerifier, code: back.searchParams.get("code") };
}
const exchange = (client, { code, codeVerifier, back }) =>
  exchangeAuthorization(ISSUER, {
    metadata,
    clientInformation: client,
    authorizationCode: code,
    codeVerifier,
    redirectUri,
    iss: back.searchParams.get("iss") ?? undefined,
    fetchFn,
    resource: new URL(`${ISSUER}/mcp`),
  });
const tokensFor = async (account, client) => exchange(client, await signIn(account, client));
const refresh = (client, refreshToken) =>
  refreshAuthorization(ISSUER, { metadata, clientInformation: client, refreshToken, fetchFn });
const whoami = async (token) => {
  const mcp = await connect(fixture, { headers: { Authorization: `Bearer ${token}` } });
  return (await mcp.callTool({ name: "whoami", arguments: {} })).structuredContent.account;
};

test("[fix-oauthfix-discovery] PRM and AS metadata advertise PKCE S256, iss, DCR and revocation", async () => {
  const challenge = await fetch(`${fixture.url}/mcp`, { method: "POST", body: "{}" });
  assert.equal(challenge.status, 401);
  assert.match(challenge.headers.get("www-authenticate"), /resource_metadata="https:\/\/oauthfix\.test\/\.well-known\/oauth-protected-resource\/mcp"/);
  const prm = await discoverOAuthProtectedResourceMetadata(`${ISSUER}/mcp`, undefined, fetchFn);
  assert.deepEqual(prm.authorization_servers, [ISSUER]);
  assert.equal(prm.resource, `${ISSUER}/mcp`);
  assert.deepEqual(metadata.code_challenge_methods_supported, ["S256"]);
  assert.equal(metadata.authorization_response_iss_parameter_supported, true);
  assert.ok(metadata.registration_endpoint && metadata.revocation_endpoint);
});

test("[fix-oauthfix-accounts] two accounts sign in with different canary credentials", async () => {
  const client = await register();
  const work = await tokensFor("work", client);
  const personal = await tokensFor("personal", client);
  for (const [tokens, account, canary] of [[work, "work", canaries.workAccount], [personal, "personal", canaries.personalAccount]]) {
    assert.ok(tokens.access_token.includes(canary) && tokens.refresh_token.includes(canary));
    assert.equal(await whoami(tokens.access_token), account);
  }
  const progress = [];
  const mcp = await connect(fixture, { era: "legacy", headers: { Authorization: `Bearer ${work.access_token}` } });
  await mcp.callTool({ name: "count", arguments: { steps: 2 } }, { onprogress: (p) => progress.push(p.message) });
  assert.deepEqual(progress, ["work 1/2", "work 2/2"]);
  const state = (await control(fixture, "GET", "/state")).body;
  assert.ok(state.tokens.some((t) => t.token === work.refresh_token && t.account === "work"));
});

test("[fix-oauthfix-pkce] a wrong verifier or a reused code gets no token", async () => {
  const client = await register();
  const flow = await signIn("work", client);
  await assert.rejects(exchange(client, { ...flow, codeVerifier: "w".repeat(43) }));
  const next = await signIn("work", client);
  await exchange(client, next);
  await assert.rejects(exchange(client, next));
});

test("[fix-oauthfix-iss] iss can be omitted or wrong, advertised or not", async () => {
  const client = await register();
  assert.equal((await signIn("work", client)).back.searchParams.get("iss"), ISSUER);
  await control(fixture, "POST", "/config", { iss: "omit" });
  assert.equal((await signIn("work", client)).back.searchParams.get("iss"), null);
  await control(fixture, "POST", "/config", { iss: "wrong" });
  assert.notEqual((await signIn("work", client)).back.searchParams.get("iss"), ISSUER);
  await control(fixture, "POST", "/config", { issAdvertised: false });
  const plain = await discoverAuthorizationServerMetadata(ISSUER, { fetchFn });
  assert.ok(!plain.authorization_response_iss_parameter_supported);
});

test("[fix-oauthfix-preregistered] a pre-registered client needs its secret and a connections callback", async () => {
  const client = canaries.preRegisteredClient;
  const tokens = await tokensFor("personal", client);
  assert.equal(await whoami(tokens.access_token), "personal");
  await assert.rejects(refresh({ client_id: client.client_id, client_secret: "wrong" }, tokens.refresh_token));
  const bad = new URL(`${fixture.url}/authorize`);
  bad.search = new URLSearchParams({ client_id: client.client_id, response_type: "code", redirect_uri: "https://elsewhere.test/cb", code_challenge: "x", code_challenge_method: "S256" });
  assert.equal((await fetch(bad, { redirect: "manual" })).status, 400);
});

test("[fix-oauthfix-refresh] refresh rotates, a reused refresh token kills its family", async () => {
  const client = await register();
  const first = await tokensFor("work", client);
  const second = await refresh(client, first.refresh_token);
  assert.notEqual(second.refresh_token, first.refresh_token);
  await assert.rejects(refresh(client, first.refresh_token), /invalid_grant|already used/);
  await assert.rejects(refresh(client, second.refresh_token));
  const state = (await control(fixture, "GET", "/state")).body;
  assert.equal(state.refreshReuse, 1);
});

test("[fix-oauthfix-revoke] expiry keeps refresh working; revocation ends access and refresh", async () => {
  const client = await register();
  const tokens = await tokensFor("work", client);
  await control(fixture, "POST", "/expire-access-tokens", {});
  await assert.rejects(whoami(tokens.access_token));
  const renewed = await refresh(client, tokens.refresh_token);
  assert.equal(await whoami(renewed.access_token), "work");
  await control(fixture, "POST", "/revoke-tokens", {});
  await assert.rejects(whoami(renewed.access_token));
  await assert.rejects(refresh(client, renewed.refresh_token));

  const again = await tokensFor("work", client);
  const response = await fetchFn(metadata.revocation_endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ token: again.refresh_token, client_id: client.client_id }),
  });
  assert.equal(response.status, 200);
  await assert.rejects(whoami(again.access_token));
});

test("[fix-oauthfix-hold] a refresh response can be held while a new sign-in happens", async () => {
  const client = await register();
  const tokens = await tokensFor("work", client);
  const { body } = await control(fixture, "POST", "/holds", { match: { grantType: "refresh_token" } });
  let done = false;
  const pending = refresh(client, tokens.refresh_token).then((t) => ((done = true), t));
  assert.equal((await control(fixture, "GET", `/holds/${body.id}/wait`)).status, 200);
  const fresh = await tokensFor("personal", client);
  assert.equal(await whoami(fresh.access_token), "personal");
  assert.equal(done, false);
  await control(fixture, "POST", `/holds/${body.id}/release`);
  assert.ok((await pending).access_token);
  assert.ok((await requests(fixture)).some((r) => r.path === "/token" && r.body.includes("grant_type=refresh_token")));
});

test("[fix-oauthfix-page] without autoApprove a browser picks the account, also over TLS", async (t) => {
  const client = await register();
  const params = { client_id: client.client_id, response_type: "code", redirect_uri: redirectUri, code_challenge: "c".repeat(43), code_challenge_method: "S256", state: "<s>" };
  const page = await fetch(`${fixture.url}/authorize?${new URLSearchParams(params)}`);
  assert.equal(page.status, 200);
  const html = await page.text();
  assert.match(html, /<button name="account" value="work">/);
  assert.ok(!html.includes('value="<s>"'));
  const approved = await fetch(`${fixture.url}/authorize`, { method: "POST", redirect: "manual", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ ...params, account: "personal" }) });
  assert.equal(approved.status, 302);
  assert.equal(new URL(approved.headers.get("location")).searchParams.get("state"), "<s>");

  try {
    execFileSync("openssl", ["version"]);
  } catch {
    return t.skip("no openssl: no TLS listener");
  }
  const status = await new Promise((resolve, reject) => {
    httpsRequest(`https://127.0.0.1:${fixture.tlsPort}/.well-known/oauth-authorization-server`, { rejectUnauthorized: false }, (r) => {
      r.resume();
      resolve(r.statusCode);
    }).on("error", reject).end();
  });
  assert.equal(status, 200);
});
