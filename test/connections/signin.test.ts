// Plan step 8, criteria 6 and 10 (upstream sign-in): the ticket, the passkey on its page, the flow
// cookie, and every refusal of the per-connection callback. A refusal sends no token request.
import { describe, expect, it } from "vitest";
import { FLOW_COOKIE, PRE, rows, withOAuth, type Ctx } from "./helpers";

const WORK = "work";

/** A connection pre-registered at the fake upstream, with its client secret from "stdin". */
async function connect(ctx: Ctx, label = "oauthfix-work") {
  ctx.oauth.preRegister(PRE.id, PRE.secret, "https://gate.test/connections/callback");
  const added = await ctx.add(label, { oauthClientId: PRE.id, clientSecret: PRE.secret });
  expect(added.status, JSON.stringify(added.body)).toBe(201);
  return added.id;
}

/** The ticket page's start, ready for the upstream to answer. */
async function started(ctx: Ctx, label = "oauthfix-work") {
  const result = await ctx.begin(await ctx.ticket(label));
  expect(result.status, JSON.stringify(result.body)).toBe(200);
  return result.redirectTo as URL;
}

describe("the sign-in ticket and its page (criterion 6, ADR-0012)", () => {
  it("[oauth-ticket-page] the page shows the connection's label and upstream URL, and sets no cookie", async () => {
    await withOAuth(async (ctx) => {
      await connect(ctx);
      const url = await ctx.ticket("oauthfix-work");
      expect(new URL(url).pathname).toBe("/connections/signin");
      const page = await ctx.gw.owner.get(new URL(url).pathname + new URL(url).search);
      const html = await page.text();
      expect(page.status).toBe(200);
      expect(html).toContain("oauthfix-work");
      expect(html).toContain("https://oauthfix.test/mcp");
      expect(page.headers.get("Content-Security-Policy")).toContain("frame-ancestors 'none'");
      expect(page.headers.getSetCookie()).toEqual([]);
      expect(ctx.flows()).toEqual([]);
    });
  });

  it("[oauth-ticket-single-use] a ticket starts one sign-in, and a second use is refused", async () => {
    await withOAuth(async (ctx) => {
      await connect(ctx);
      const url = await ctx.ticket("oauthfix-work");
      expect((await ctx.begin(url)).status).toBe(200);
      const again = await ctx.begin(url);
      expect(again.status).toBe(400);
      expect(again.redirectTo).toBeUndefined();
      expect(ctx.flows().length).toBe(1);
      const page = await ctx.gw.owner.get(new URL(url).pathname + new URL(url).search);
      expect(page.status).toBe(400);
    });
  });

  it("[oauth-ticket-expiry] a ticket lasts 5 minutes", async () => {
    await withOAuth(async (ctx) => {
      await connect(ctx);
      const url = await ctx.ticket("oauthfix-work");
      const [ticket] = rows<{ expires_at: number; purpose: string }>("SELECT expires_at, purpose FROM tickets");
      expect(ticket?.purpose).toBe("signin");
      expect(Math.abs((ticket?.expires_at as number) - Date.now() - 5 * 60_000)).toBeLessThan(5_000);
      ctx.gw.owner.state.storage.sql.exec("UPDATE tickets SET expires_at = ?", Date.now() - 1);
      expect((await ctx.begin(url)).status).toBe(400);
      expect(ctx.flows()).toEqual([]);
    });
  });

  it("[oauth-ticket-binding] a ticket is bound to its connection and generation: a sign-in since makes it stale", async () => {
    await withOAuth(async (ctx) => {
      await connect(ctx);
      await connect(ctx, "oauthfix-home");
      const stale = await ctx.ticket("oauthfix-work");
      const other = await ctx.ticket("oauthfix-home");
      ctx.gw.owner.state.storage.sql.exec("UPDATE connections SET generation = generation + 1 WHERE label = 'oauthfix-work'");
      expect((await ctx.begin(stale)).status).toBe(400);
      // The other connection's ticket starts a flow for that connection only.
      const redirectTo = (await ctx.begin(other)).redirectTo as URL;
      expect(redirectTo.searchParams.get("redirect_uri")).toBe(`https://gate.test/connections/callback/${ctx.connection("oauthfix-home").id}`);
      expect(ctx.flows().map((f) => f.connection_id)).toEqual([ctx.connection("oauthfix-home").id]);
    });
  });

  it("[oauth-ticket-passkey] without a passkey assertion made for this ticket no flow starts", async () => {
    await withOAuth(async (ctx) => {
      await connect(ctx);
      const { owner } = ctx.gw;
      const url = await ctx.ticket("oauthfix-work");
      const ticket = new URL(url).searchParams.get("ticket") as string;
      // No assertion at all, and an assertion with nothing asked for.
      expect((await owner.post("/connections/signin/start", { ticket })).status).toBe(400);
      const bogus = await owner.key.assert("not-a-challenge");
      expect((await owner.post("/connections/signin/start", { ticket, response: bogus })).status).toBe(400);
      // A challenge made for another ticket does not answer this one.
      const otherTicket = await ctx.ticket("oauthfix-work");
      const challenge = await (await owner.post("/connections/signin/challenge", { ticket: otherTicket.split("ticket=")[1] })).json<{ challenge: string }>();
      expect((await owner.post("/connections/signin/start", { ticket, response: await owner.key.assert(challenge.challenge) })).status).toBe(400);
      // A challenge answers once.
      const mine = await (await owner.post("/connections/signin/challenge", { ticket })).json<{ challenge: string }>();
      const response = await owner.key.assert(mine.challenge);
      expect((await owner.post("/connections/signin/start", { ticket, response })).status).toBe(200);
      expect((await owner.post("/connections/signin/start", { ticket, response })).status).toBe(400);
      expect(ctx.flows().length).toBe(1);
    });
  });

  it("[oauth-ticket-origin] the ticket page's POSTs come from yugate's own pages only", async () => {
    await withOAuth(async (ctx) => {
      await connect(ctx);
      const ticket = new URL(await ctx.ticket("oauthfix-work")).searchParams.get("ticket");
      for (const path of ["/connections/signin/challenge", "/connections/signin/start"]) {
        const refused = await ctx.gw.owner.post(path, { ticket }, { Origin: "https://evil.test" });
        expect(refused.status).toBe(403);
      }
      expect(ctx.flows()).toEqual([]);
    });
  });

  it("[oauth-flow-start] the flow binds connection, generation, issuer, token endpoint and client; state is hashed and the verifier sealed", async () => {
    await withOAuth(async (ctx) => {
      const id = await connect(ctx);
      const result = await ctx.begin(await ctx.ticket("oauthfix-work"));
      const to = result.redirectTo as URL;
      expect(`${to.origin}${to.pathname}`).toBe("https://oauthfix.test/authorize");
      expect(to.searchParams.get("client_id")).toBe(PRE.id);
      expect(to.searchParams.get("redirect_uri")).toBe(`https://gate.test/connections/callback/${id}`);
      expect(to.searchParams.get("response_type")).toBe("code");
      expect(to.searchParams.get("code_challenge_method")).toBe("S256");
      expect(to.searchParams.get("resource")).toBe("https://oauthfix.test/mcp");
      const state = to.searchParams.get("state") as string;
      expect(state.length).toBeGreaterThanOrEqual(32);
      const [flow] = ctx.flows();
      expect(flow).toMatchObject({
        connection_id: id, generation: 1, purpose: "signin", issuer: "https://oauthfix.test",
        token_endpoint: "https://oauthfix.test/token", oauth_client_id: PRE.id, used_at: null,
      });
      expect(Math.abs(flow?.expires_at - Date.now() - 10 * 60_000)).toBeLessThan(5_000);
      // The cookie: `__Host-`, HttpOnly, Secure, SameSite=Lax, and only its hash is stored.
      const cookie = ctx.gw.owner.cookies.get(FLOW_COOKIE) as string;
      expect(cookie.length).toBeGreaterThanOrEqual(32);
      const set = (await (async () => {
        const again = await ctx.begin(await ctx.ticket("oauthfix-work"));
        return again.status;
      })());
      expect(set).toBe(200);
      // Neither `state`, the cookie nor the verifier is in the database in the clear.
      const dump = JSON.stringify(ctx.gw.rows("SELECT * FROM upstream_flows")) ;
      expect(dump).not.toContain(state);
      expect(dump).not.toContain(cookie);
      expect(flow?.state_hash).toMatch(/^[0-9a-f]{64}$/);
      expect(flow?.verifier_ct).not.toBeNull();
    });
  });

  it("[oauth-flow-cookie] the flow cookie is __Host-, HttpOnly, Secure and SameSite=Lax", async () => {
    await withOAuth(async (ctx) => {
      await connect(ctx);
      const { owner } = ctx.gw;
      const ticket = new URL(await ctx.ticket("oauthfix-work")).searchParams.get("ticket");
      const challenge = await (await owner.post("/connections/signin/challenge", { ticket })).json<{ challenge: string }>();
      const response = await owner.post("/connections/signin/start", { ticket, response: await owner.key.assert(challenge.challenge) });
      const line = response.headers.getSetCookie().find((c) => c.startsWith(`${FLOW_COOKIE}=`)) as string;
      expect(line).toMatch(/; Path=\//);
      expect(line).toContain("Secure");
      expect(line).toContain("HttpOnly");
      expect(line).toContain("SameSite=Lax");
      expect(line).not.toMatch(/Domain=/i);
      expect(response.headers.get("Cache-Control")).toBe("no-store");
    });
  });
});

describe("the callback of one connection (criterion 6; criterion 10, upstream sign-in; R-G6)", () => {
  it("[oauth-callback-ok] the right browser, state, connection and iss finish the sign-in: tokens sealed, generation up, status ready", async () => {
    await withOAuth(async (ctx) => {
      const id = await connect(ctx);
      expect(ctx.connection("oauthfix-work")).toMatchObject({ status: "needs_signin", generation: 1, auth_kind: "oauth" });
      const response = await ctx.signIn("oauthfix-work", WORK);
      expect(response.status).toBe(200);
      const html = await response.text();
      expect(html).toContain("oauthfix-work");
      expect(response.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
      expect(ctx.connection("oauthfix-work")).toMatchObject({ status: "ready", generation: 2 });
      const kinds = rows<{ kind: string; generation: number }>("SELECT kind, generation FROM credentials WHERE connection_id = ? ORDER BY kind", id);
      expect(kinds).toEqual([
        { kind: "access_token", generation: 2 }, { kind: "client_secret", generation: 2 }, { kind: "refresh_token", generation: 2 },
      ]);
      // The exchange used the recorded client, redirect URI and verifier; the flow is spent and wiped.
      const [exchange] = ctx.oauth.tokenRequests("authorization_code");
      expect(new URLSearchParams(exchange?.body).get("redirect_uri")).toBe(`https://gate.test/connections/callback/${id}`);
      expect(exchange?.authorization).toMatch(/^Basic /);
      const [flow] = ctx.flows();
      expect(flow?.used_at).not.toBeNull();
      expect([flow?.verifier_ct, flow?.wrapped_dek, flow?.verifier_iv, flow?.dek_iv]).toEqual([null, null, null, null]);
      // The flow cookie is cleared.
      expect(response.headers.getSetCookie().some((c) => c.startsWith(`${FLOW_COOKIE}=;`) || /Max-Age=0/.test(c))).toBe(true);
    });
  });

  it("[oauth-callback-replay] the same callback twice finishes once; the second is refused with no token request", async () => {
    await withOAuth(async (ctx) => {
      await connect(ctx);
      const to = await started(ctx);
      const back = await ctx.oauth.authorize(to, WORK);
      const path = back.pathname + back.search;
      expect((await ctx.gw.owner.get(path)).status).toBe(200);
      const requests = ctx.oauth.tokenRequests().length;
      const second = await ctx.gw.owner.get(path);
      expect(second.status).toBe(400);
      expect(ctx.oauth.tokenRequests().length).toBe(requests);
      expect(ctx.connection("oauthfix-work").generation).toBe(2);
    });
  });

  it("[oauth-callback-other-browser] a callback from a browser without the flow cookie is refused, and does not spend the flow", async () => {
    await withOAuth(async (ctx) => {
      await connect(ctx);
      const to = await started(ctx);
      const back = await ctx.oauth.authorize(to, WORK);
      const path = back.pathname + back.search;
      expect((await ctx.gw.owner.get(path, { cookies: false })).status).toBe(400);
      // Another cookie of the right name is no better.
      expect((await ctx.gw.owner.get(path, { cookies: false, headers: { Cookie: `${FLOW_COOKIE}=${"x".repeat(43)}` } })).status).toBe(400);
      expect(ctx.oauth.tokenRequests()).toEqual([]);
      // The owner's own browser can still finish.
      expect((await ctx.gw.owner.get(path)).status).toBe(200);
    });
  });

  it("[oauth-callback-other-connection] a callback on another connection's path is refused", async () => {
    await withOAuth(async (ctx) => {
      await connect(ctx, "oauthfix-work");
      const otherId = await connect(ctx, "oauthfix-home");
      const to = await started(ctx, "oauthfix-work");
      const back = await ctx.oauth.authorize(to, WORK);
      const wrongPath = `/connections/callback/${otherId}${back.search}`;
      expect((await ctx.gw.owner.get(wrongPath)).status).toBe(400);
      expect(ctx.oauth.tokenRequests()).toEqual([]);
      expect(ctx.connection("oauthfix-home")).toMatchObject({ status: "needs_signin", generation: 1 });
      // Neither a path of no connection.
      expect((await ctx.gw.owner.get(`/connections/callback/${"0".repeat(32)}${back.search}`)).status).toBe(400);
    });
  });

  it("[oauth-callback-wrong-iss] a callback whose iss is not the recorded issuer is refused, and its flow is spent", async () => {
    await withOAuth(async (ctx) => {
      await connect(ctx);
      ctx.oauth.iss = "wrong";
      const to = await started(ctx);
      const response = await ctx.finish(to, WORK);
      expect(response.status).toBe(400);
      expect(ctx.oauth.tokenRequests()).toEqual([]);
      expect(ctx.connection("oauthfix-work")).toMatchObject({ status: "needs_signin", generation: 1 });
      // A second try with the right iss does not revive it.
      ctx.oauth.iss = "correct";
      const back = await ctx.oauth.authorize(to, WORK);
      expect((await ctx.gw.owner.get(back.pathname + back.search)).status).toBe(400);
      expect(ctx.oauth.tokenRequests()).toEqual([]);
    });
  });

  it("[oauth-callback-no-iss] a callback with no iss while the upstream advertises it is refused", async () => {
    await withOAuth(async (ctx) => {
      await connect(ctx);
      expect(ctx.connection("oauthfix-work").iss_advertised).toBe(1);
      ctx.oauth.iss = "omit";
      const response = await ctx.finish(await started(ctx), WORK);
      expect(response.status).toBe(400);
      expect(ctx.oauth.tokenRequests()).toEqual([]);
    });
  });

  it("[oauth-callback-iss-unadvertised] an upstream that does not advertise iss may omit it, but a wrong one is still refused", async () => {
    await withOAuth(async (ctx) => {
      ctx.oauth.issAdvertised = false;
      await connect(ctx);
      expect(ctx.connection("oauthfix-work").iss_advertised).toBe(0);
      ctx.oauth.iss = "omit";
      expect((await ctx.finish(await started(ctx), WORK)).status).toBe(200);
      ctx.oauth.iss = "wrong";
      expect((await ctx.finish(await started(ctx), WORK)).status).toBe(400);
    });
  });

  it("[oauth-callback-state] a missing, unknown or expired state is refused", async () => {
    await withOAuth(async (ctx) => {
      const id = await connect(ctx);
      const to = await started(ctx);
      const back = await ctx.oauth.authorize(to, WORK);
      const code = back.searchParams.get("code") as string;
      const base = `/connections/callback/${id}`;
      const iss = "https://oauthfix.test";
      expect((await ctx.gw.owner.get(`${base}?code=${code}&iss=${iss}`)).status).toBe(400);
      expect((await ctx.gw.owner.get(`${base}?code=${code}&state=${"a".repeat(43)}&iss=${iss}`)).status).toBe(400);
      ctx.gw.owner.state.storage.sql.exec("UPDATE upstream_flows SET expires_at = ?", Date.now() - 1);
      expect((await ctx.gw.owner.get(base + back.search)).status).toBe(400);
      expect(ctx.oauth.tokenRequests()).toEqual([]);
    });
  });

  it("[oauth-callback-generation] a flow from before the connection was signed in again is refused", async () => {
    await withOAuth(async (ctx) => {
      await connect(ctx);
      const to = await started(ctx);
      ctx.gw.owner.state.storage.sql.exec("UPDATE connections SET generation = generation + 1 WHERE label = 'oauthfix-work'");
      expect((await ctx.finish(to, WORK)).status).toBe(400);
      expect(ctx.oauth.tokenRequests()).toEqual([]);
      expect(ctx.connection("oauthfix-work").generation).toBe(2);
    });
  });

  it("[oauth-callback-denied] an error answer from the upstream ends the flow without a token request", async () => {
    await withOAuth(async (ctx) => {
      const id = await connect(ctx);
      const to = await started(ctx);
      const state = to.searchParams.get("state");
      const response = await ctx.gw.owner.get(`/connections/callback/${id}?error=access_denied&state=${state}&iss=https://oauthfix.test`);
      expect(response.status).toBe(400);
      expect(await response.text()).not.toContain("access_denied");
      expect(ctx.oauth.tokenRequests()).toEqual([]);
      expect(ctx.connection("oauthfix-work").status).toBe("needs_signin");
    });
  });

  it("[oauth-callback-restart] a flow finishes after the object lost everything it holds in memory", async () => {
    await withOAuth(async (ctx) => {
      await connect(ctx);
      const to = await started(ctx);
      // What a restart loses: every in-memory table. The flow and its sealed verifier are in SQLite.
      const instance = ctx.gw.owner.instance as unknown as Record<string, unknown>;
      const transport = ctx.gw.owner.instance.mcp.transport;
      const anonymous = ctx.gw.owner.instance.mcp.anonymous;
      const { McpState } = await import("../../src/mcp/state");
      const fresh = new McpState();
      fresh.transport = transport;
      fresh.anonymous = anonymous;
      fresh.storage = ctx.gw.owner.state.storage;
      instance.mcp = fresh;
      const response = await ctx.finish(to, WORK);
      expect(response.status).toBe(200);
      expect(ctx.connection("oauthfix-work")).toMatchObject({ status: "ready", generation: 2 });
      const exchange = ctx.oauth.tokenRequests("authorization_code")[0];
      expect(new URLSearchParams(exchange?.body).get("code_verifier")).toMatch(/^[A-Za-z0-9._~-]{43,128}$/);
    });
  });

  it("[oauth-callback-no-secrets-at-rest] no token, client secret or verifier is in the database in the clear", async () => {
    await withOAuth(async (ctx) => {
      await connect(ctx);
      const to = await started(ctx);
      const verifierProbe = ctx.gw.rows("SELECT * FROM upstream_flows");
      expect(JSON.stringify(verifierProbe)).not.toContain("code_verifier");
      expect((await ctx.finish(to, WORK)).status).toBe(200);
      const exchange = ctx.oauth.tokenRequests("authorization_code")[0];
      const verifier = new URLSearchParams(exchange?.body).get("code_verifier") as string;
      const secrets = [verifier, PRE.secret, ctx.oauth.accessTokenOf(WORK), ...[...ctx.oauth.tokens].filter(([, r]) => r.type === "refresh_token").map(([t]) => t)];
      const tables = ["credentials", "upstream_flows", "tickets", "connections"];
      const dump = tables.map((t) => JSON.stringify(ctx.gw.rows(`SELECT * FROM ${t}`, ))).join("\n");
      for (const secret of secrets) {
        expect(dump).not.toContain(secret);
        expect(dump).not.toContain(btoa(secret));
      }
    });
  });
});
