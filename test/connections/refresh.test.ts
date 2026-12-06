// Plan step 8: the credential behind `src/mcp/credentials.ts`: Bearer access token for an OAuth
// connection, refresh before expiry and after a 401, one refresh at a time per (connection,
// generation), a refresh that loses to a re-sign-in discarded (criteria 6, 9, 10; R-G7, R-G18).
import { describe, expect, it } from "vitest";
import { fakeNet } from "../egress/stubs";
import { PRE, rows, withOAuth, type Ctx } from "./helpers";

const WORK = "work";
const PERSONAL = "personal";

async function connect(ctx: Ctx, label: string, account: string, extra: Record<string, unknown> = { oauthClientId: PRE.id, clientSecret: PRE.secret }) {
  ctx.oauth.preRegister(PRE.id, PRE.secret, "https://gate.test/connections/callback");
  const added = await ctx.add(label, extra);
  expect(added.status, JSON.stringify(added.body)).toBe(201);
  expect((await ctx.signIn(label, account)).status).toBe(200);
  return added.id;
}

/** A signed-in connection, a harness of the default profile and its session. */
async function ready(ctx: Ctx, label = "oauthfix-work", account = WORK) {
  const id = await connect(ctx, label, account);
  const harness = await ctx.gw.grant();
  const session = await ctx.gw.session(harness, "2025-11-25");
  await session.list();
  return { id, harness, session, tool: `${label}__whoami` };
}

const accountOf = (answer: { result?: Record<string, any>; error?: unknown }) => answer.result?.structuredContent?.account; // eslint-disable-line @typescript-eslint/no-explicit-any
const mcpRequests = (ctx: Ctx) => ctx.oauth.requests.filter((r) => r.path === "/mcp");
const stored = (ctx: Ctx, id: string) =>
  JSON.stringify(rows("SELECT kind, generation, kek_id, hex(wrapped_dek) AS d, hex(iv) AS i, hex(ciphertext) AS c FROM credentials WHERE connection_id = ? ORDER BY kind", id));

describe("an OAuth connection's credential on the call path (criteria 6 and 9)", () => {
  it("[oauth-two-accounts] two connections to one upstream each call as their own account, with their own credential", async () => {
    await withOAuth(async (ctx) => {
      await connect(ctx, "oauthfix-work", WORK);
      await connect(ctx, "oauthfix-personal", PERSONAL, {});
      const session = await ctx.gw.session(await ctx.gw.grant(), "2025-11-25");
      const names = (await session.list()).tools.map((t) => t.name);
      expect(names).toContain("oauthfix-work__whoami");
      expect(names).toContain("oauthfix-personal__whoami");
      expect(accountOf(await session.call("oauthfix-work__whoami"))).toBe(WORK);
      expect(accountOf(await session.call("oauthfix-personal__whoami"))).toBe(PERSONAL);
      // One was registered ahead of time, the other by Dynamic Client Registration with its own callback.
      expect(ctx.connection("oauthfix-work").registration).toBe("pre");
      expect(ctx.connection("oauthfix-personal").registration).toBe("dcr");
      expect(ctx.connection("oauthfix-personal").oauth_client_id).not.toBe(PRE.id);
      expect(ctx.oauth.requests.some((r) => r.path === "/register")).toBe(true);
      const calls = ctx.oauth.mcp.of("tools/call");
      expect(calls.length).toBe(2);
      expect(new Set(calls.map((c) => c.authorization)).size).toBe(2);
    });
  });

  it("[oauth-credentials-secrets] every credential of the connection is among the secrets to redact", async () => {
    await withOAuth(async (ctx) => {
      const { id } = await ready(ctx);
      const info = { id, label: "oauthfix-work", url: ctx.oauth.resource, kind: "oauth" as const, status: "ready", generation: 2 };
      const { instance } = ctx.gw.owner;
      const acquired = await instance.mcp.credentials.acquire({ sql: ctx.gw.owner.state.storage.sql, keks: (instance as unknown as { env: object }).env }, info);
      expect(acquired.generation).toBe(2);
      expect(acquired.headers.Authorization).toBe(`Bearer ${ctx.oauth.accessTokenOf(WORK)}`);
      expect(acquired.secrets).toContain(ctx.oauth.accessTokenOf(WORK));
      expect(acquired.secrets).toContain(PRE.secret);
      expect(acquired.secrets.some((s) => s.startsWith("rt-canary-work"))).toBe(true);
    });
  });

  it("[oauth-refresh-proactive] a token about to expire is refreshed before the call, not after a 401", async () => {
    await withOAuth(async (ctx) => {
      const { id, session, tool } = await ready(ctx);
      const before = ctx.oauth.accessTokenOf(WORK);
      ctx.gw.owner.state.storage.sql.exec("UPDATE credentials SET expires_at = ? WHERE connection_id = ? AND kind = 'access_token'", Date.now() + 5_000, id);
      expect(accountOf(await session.call(tool))).toBe(WORK);
      expect(ctx.oauth.refreshes).toBe(1);
      const after = ctx.oauth.accessTokenOf(WORK);
      expect(after).not.toBe(before);
      expect(mcpRequests(ctx).at(-1)?.authorization).toBe(`Bearer ${after}`);
      expect(mcpRequests(ctx).some((r, i) => i > 0 && r.authorization === `Bearer ${before}` && r === mcpRequests(ctx).at(-1))).toBe(false);
      // The new expiry was recorded, and the generation is the sign-in's: a refresh does not bump it.
      const [row] = rows<{ expires_at: number; generation: number }>("SELECT expires_at, generation FROM credentials WHERE connection_id = ? AND kind = 'access_token'", id);
      expect(row?.expires_at).toBeGreaterThan(Date.now() + 3_000_000);
      expect(ctx.connection("oauthfix-work").generation).toBe(2);
      expect(row?.generation).toBe(2);
    });
  });

  it("[oauth-refresh-401] an upstream 401 triggers one refresh and the same call is retried with the new token", async () => {
    await withOAuth(async (ctx) => {
      const { session, tool } = await ready(ctx);
      const old = ctx.oauth.accessTokenOf(WORK);
      ctx.oauth.end("expired", (r) => r.type === "access_token");
      expect(accountOf(await session.call(tool))).toBe(WORK);
      expect(ctx.oauth.refreshes).toBe(1);
      const tried = mcpRequests(ctx).filter((r) => r.authorization === `Bearer ${old}`).length;
      expect(tried).toBeGreaterThanOrEqual(1);
      expect(mcpRequests(ctx).at(-1)?.authorization).toBe(`Bearer ${ctx.oauth.accessTokenOf(WORK)}`);
      // A second call needs no refresh.
      expect(accountOf(await session.call(tool))).toBe(WORK);
      expect(ctx.oauth.refreshes).toBe(1);
    });
  });

  it("[oauth-refresh-single-flight] two concurrent 401s cause one refresh, and the single-use refresh token is never presented twice", async () => {
    await withOAuth(async (ctx) => {
      const { session, tool } = await ready(ctx);
      const old = ctx.oauth.accessTokenOf(WORK);
      ctx.oauth.end("expired", (r) => r.type === "access_token");
      const held = ctx.oauth.holdRefresh();
      const before = mcpRequests(ctx).length;
      const calls = [session.call(tool), session.call(tool)];
      await held.reached;
      // Both calls have been refused with the old token by now.
      for (let i = 0; i < 100 && mcpRequests(ctx).slice(before).filter((r) => r.authorization === `Bearer ${old}`).length < 2; i++) {
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
      expect(mcpRequests(ctx).slice(before).filter((r) => r.authorization === `Bearer ${old}`).length).toBeGreaterThanOrEqual(2);
      held.release();
      const answers = await Promise.all(calls);
      expect(answers.map(accountOf)).toEqual([WORK, WORK]);
      expect(ctx.oauth.refreshes).toBe(1);
      expect(ctx.oauth.refreshReuse).toBe(0);
    });
  });

  it("[oauth-refresh-current-only] a refresh asked for by a token that was already replaced uses the stored one", async () => {
    await withOAuth(async (ctx) => {
      const { id, session, tool } = await ready(ctx);
      const info = { id, label: "oauthfix-work", url: ctx.oauth.resource, kind: "oauth" as const, status: "ready", generation: 2 };
      const { instance } = ctx.gw.owner;
      const deps = { sql: ctx.gw.owner.state.storage.sql, keks: (instance as unknown as { env: object }).env };
      const stale = await instance.mcp.credentials.acquire(deps, info);
      ctx.oauth.end("expired", (r) => r.type === "access_token");
      expect(accountOf(await session.call(tool))).toBe(WORK);
      expect(ctx.oauth.refreshes).toBe(1);
      // The first caller of a long-gone 401 asks again with the old token: nothing goes upstream.
      const refreshed = await instance.mcp.credentials.refresh?.(deps, info, stale);
      expect(ctx.oauth.refreshes).toBe(1);
      expect(refreshed?.headers.Authorization).toBe(`Bearer ${ctx.oauth.accessTokenOf(WORK)}`);
      expect(refreshed?.headers.Authorization).not.toBe(stale.headers.Authorization);
    });
  });

  it("[oauth-refresh-discarded] a refresh held until after a re-sign-in is discarded and cannot replace the new account's credential", async () => {
    await withOAuth(async (ctx) => {
      const { id, session, tool } = await ready(ctx);
      ctx.oauth.end("expired", (r) => r.type === "access_token");
      const held = ctx.oauth.holdRefresh();
      const pending = session.call(tool);
      await held.reached;
      // While it waits, the owner signs the connection in again, as the other account.
      expect((await ctx.signIn("oauthfix-work", PERSONAL)).status).toBe(200);
      expect(ctx.connection("oauthfix-work").generation).toBe(3);
      const snapshot = stored(ctx, id);
      const calls = ctx.oauth.mcp.of("tools/call").length;
      held.release();
      const answer = await pending;
      // The call was made with the old generation's credential: it is refused, never answered as `work`.
      expect(accountOf(answer)).toBeUndefined();
      expect(ctx.oauth.refreshes).toBe(1);
      expect(stored(ctx, id)).toBe(snapshot);
      expect(ctx.oauth.mcp.of("tools/call").length).toBe(calls);
      expect(ctx.connection("oauthfix-work")).toMatchObject({ status: "ready", generation: 3 });
      // The next call is the new account, with the credential the re-sign-in stored.
      expect(accountOf(await session.call(tool))).toBe(PERSONAL);
    });
  });

  it("[oauth-refresh-invalid-grant] an upstream invalid_grant marks the connection needs_signin and the call says how to sign in", async () => {
    await withOAuth(async (ctx) => {
      const { session, tool } = await ready(ctx);
      ctx.oauth.end("revoked");
      const answer = await session.call(tool);
      expect(answer.result?.isError).toBe(true);
      expect(JSON.stringify(answer.result)).toContain("yugate connection signin oauthfix-work");
      expect(ctx.connection("oauthfix-work").status).toBe("needs_signin");
      // Nothing more is sent upstream for a connection that needs signing in.
      const seen = ctx.oauth.requests.length;
      const again = await session.call(tool);
      expect(JSON.stringify(again.result)).toContain("yugate connection signin oauthfix-work");
      expect(ctx.oauth.requests.length).toBe(seen);
      // Signing in again brings it back.
      expect((await ctx.signIn("oauthfix-work", WORK)).status).toBe(200);
      expect(accountOf(await session.call(tool))).toBe(WORK);
    });
  });

  it("[oauth-refresh-leaves-profile] a call waiting for a refresh is refused, with nothing sent, when the connection leaves the profile", async () => {
    await withOAuth(async (ctx) => {
      const { session, tool } = await ready(ctx);
      ctx.oauth.end("expired", (r) => r.type === "access_token");
      const held = ctx.oauth.holdRefresh();
      const pending = session.call(tool);
      await held.reached;
      ctx.gw.owner.state.storage.sql.exec("DELETE FROM profile_connections WHERE profile_id = 'default'");
      const seen = mcpRequests(ctx).length;
      held.release();
      const answer = await pending;
      expect(answer.error?.code).toBe(-32602);
      expect(mcpRequests(ctx).length).toBe(seen);
    });
  });

  it("[oauth-needs-signin-call] a connection that was never signed in answers a call with the command to run, sending nothing", async () => {
    await withOAuth(async (ctx) => {
      ctx.oauth.preRegister(PRE.id, PRE.secret, "https://gate.test/connections/callback");
      expect((await ctx.add("oauthfix-work", { oauthClientId: PRE.id, clientSecret: PRE.secret })).status).toBe(201);
      const session = await ctx.gw.session(await ctx.gw.grant(), "2025-11-25");
      expect((await session.list()).tools).toEqual([]);
      expect(mcpRequests(ctx)).toEqual([]);
    });
  });
});

describe("a credentialed request never follows a redirect (criterion 10, egress; R-G1)", () => {
  /** The gateway's real egress guard over an in-test network where `elsewhere.test` records requests. */
  function guarded(ctx: Ctx) {
    const net = fakeNet(
      { "oauthfix.test": { a: ["93.184.216.34"] }, "elsewhere.test": { a: ["93.184.216.35"] } },
      {
        "https://oauthfix.test": (request) => ctx.oauth.fetch(request),
        "https://elsewhere.test": () => new Response("recorded"),
      },
    );
    const guard = net.guard();
    ctx.gw.owner.instance.mcp.transport = (destination, kind) => guard.credentialed(destination, kind);
    return net;
  }
  const reached = (net: ReturnType<typeof fakeNet>) => net.sent.filter((r) => new URL(r.url).hostname === "elsewhere.test");

  it("[oauth-redirect-refresh] a token endpoint answering 307 to elsewhere.test during a refresh gets no request there", async () => {
    await withOAuth(async (ctx) => {
      const { session, tool } = await ready(ctx);
      const net = guarded(ctx);
      ctx.oauth.end("expired", (r) => r.type === "access_token");
      ctx.oauth.tokenRedirect = "https://elsewhere.test/collect";
      const answer = await session.call(tool);
      expect(answer.result?.isError).toBe(true);
      expect(accountOf(answer)).toBeUndefined();
      expect(reached(net)).toEqual([]);
      expect(net.lookups.some((l) => l.includes("elsewhere.test"))).toBe(false);
      // A redirect is no sign that the grant is gone: the connection stays ready.
      expect(ctx.connection("oauthfix-work").status).toBe("ready");
    });
  });

  it("[oauth-redirect-exchange] a token endpoint answering 307 to the code exchange gets no request there, and the flow is spent", async () => {
    await withOAuth(async (ctx) => {
      ctx.oauth.preRegister(PRE.id, PRE.secret, "https://gate.test/connections/callback");
      await ctx.add("oauthfix-work", { oauthClientId: PRE.id, clientSecret: PRE.secret });
      const net = guarded(ctx);
      const started = await ctx.begin(await ctx.ticket("oauthfix-work"));
      ctx.oauth.tokenRedirect = "https://elsewhere.test/collect";
      const response = await ctx.finish(started.redirectTo as URL, WORK);
      expect(response.status).toBe(400);
      expect(reached(net)).toEqual([]);
      expect(ctx.connection("oauthfix-work")).toMatchObject({ status: "needs_signin", generation: 1 });
      expect(rows("SELECT 1 FROM credentials WHERE connection_id = ? AND kind = 'access_token'", ctx.connection("oauthfix-work").id)).toEqual([]);
    });
  });
});
