// Plan step 9, criteria 10 and 11 (ADR-0011): when an OAuth connection's sign-in has ended, the call
// answers per protocol era with a reconnect link, and the link is single use, short, and bound.
import { CLIENT_CAPABILITIES_META_KEY, CLIENT_INFO_META_KEY, PROTOCOL_VERSION_META_KEY } from "@modelcontextprotocol/server";
import { describe, expect, it } from "vitest";
import { callDigest, mintState, readState } from "../../src/mcp/reconnect";
import { PRE, rows, withOAuth, type Ctx } from "../connections/helpers";
import type { Harness } from "./helpers";

const WORK = "work";
const PERSONAL = "personal";
const MODERN = "2026-07-28";
const TICKET_URL = /^https:\/\/gate\.test\/connections\/signin\?ticket=[A-Za-z0-9_-]{43}$/;

async function connect(ctx: Ctx, label: string, account: string, extra: Record<string, unknown> = { oauthClientId: PRE.id, clientSecret: PRE.secret }) {
  ctx.oauth.preRegister(PRE.id, PRE.secret, "https://gate.test/connections/callback");
  const added = await ctx.add(label, extra);
  expect(added.status, JSON.stringify(added.body)).toBe(201);
  expect((await ctx.signIn(label, account)).status).toBe(200);
  return added.id;
}

/** A signed-in connection whose tools the default profile's harness has listed. */
async function ready(ctx: Ctx, label = "oauthfix-work", account = WORK) {
  const id = await connect(ctx, label, account);
  const harness = await ctx.gw.grant();
  await (await ctx.gw.session(harness, "2025-11-25")).list();
  return { id, harness, tool: `${label}__whoami` };
}

/** The upstream ends the sign-in for good: its tokens are revoked. */
const endSignin = (ctx: Ctx) => ctx.oauth.end("revoked");
const accountOf = (answer: { result?: Record<string, any>; error?: unknown }) => answer.result?.structuredContent?.account; // eslint-disable-line @typescript-eslint/no-explicit-any
const tickets = () => rows<{ purpose: string; connection_id: string; grant_id: string | null; generation: number; expires_at: number; used_at: number | null }>(
  "SELECT purpose, connection_id, grant_id, generation, expires_at, used_at FROM tickets WHERE purpose = 'reconnect'",
);
/** The sign-ins that reconnect links started (the sign-in that made the connection ready is not among them). */
const flowsOf = (ctx: Ctx) => ctx.flows().filter((f) => f.purpose === "reconnect");
const environment = (ctx: Ctx) => (ctx.gw.owner.instance as unknown as { env: object }).env;

interface ModernOptions {
  url?: boolean;
  state?: string;
  responses?: Record<string, unknown>;
}

/** A 2026-07-28 `tools/call` written out by hand, so that `_meta` says exactly what the test wants. */
function modernCall(harness: Harness, name: string, args: Record<string, unknown> = {}, options: ModernOptions = {}) {
  const params = {
    name,
    arguments: args,
    _meta: {
      [PROTOCOL_VERSION_META_KEY]: MODERN,
      [CLIENT_INFO_META_KEY]: { name: "harness", version: "1.0.0" },
      [CLIENT_CAPABILITIES_META_KEY]: options.url ? { elicitation: { url: {} } } : {},
    },
    ...(options.state === undefined ? {} : { requestState: options.state }),
    ...(options.responses === undefined ? {} : { inputResponses: options.responses }),
  };
  return harness.rpc("tools/call", params, { headers: { "MCP-Protocol-Version": MODERN, "Mcp-Method": "tools/call", "Mcp-Name": name } });
}

const text = (result: Record<string, any> | undefined) => JSON.stringify(result?.content ?? []); // eslint-disable-line @typescript-eslint/no-explicit-any

describe("the era matrix (criterion 11, ADR-0011)", () => {
  it("[reconnect-modern-url] 2026-07-28 with URL elicitation in _meta: an input_required result with a URL request", async () => {
    await withOAuth(async (ctx) => {
      const { harness, tool } = await ready(ctx);
      endSignin(ctx);
      const reply = await modernCall(harness, tool, {}, { url: true });
      const result = reply.final?.result;
      expect(reply.final?.error, reply.text).toBeUndefined();
      expect(result?.resultType).toBe("input_required");
      const request = result?.inputRequests?.reconnect;
      expect(request?.method).toBe("elicitation/create");
      expect(request?.params?.mode).toBe("url");
      expect(request?.params?.url).toMatch(TICKET_URL);
      expect(request?.params?.elicitationId).toBeUndefined();
      expect(request?.params?.message).toContain("oauthfix-work");
      expect(typeof result?.requestState).toBe("string");
      expect((result?.requestState as string).length).toBeGreaterThan(20);
      // The link is a reconnect ticket for this connection, grant and generation, good for 10 minutes.
      const [ticket] = tickets();
      expect(tickets().length).toBe(1);
      expect(ticket).toMatchObject({ purpose: "reconnect", connection_id: ctx.connection("oauthfix-work").id, grant_id: harness.grantId, generation: ctx.connection("oauthfix-work").generation, used_at: null });
      expect(Math.abs((ticket?.expires_at as number) - Date.now() - 10 * 60_000)).toBeLessThan(5_000);
      // Nothing of the ticket or the state is kept in the clear.
      const token = new URL(request.params.url).searchParams.get("ticket") as string;
      expect(JSON.stringify(rows("SELECT * FROM tickets"))).not.toContain(token);
      expect(ctx.connection("oauthfix-work").status).toBe("needs_signin");
    });
  });

  it("[reconnect-modern-url-stored-state] the same answer when the connection already needs signing in (nothing is asked of the upstream)", async () => {
    await withOAuth(async (ctx) => {
      const { harness, tool } = await ready(ctx);
      ctx.gw.owner.state.storage.sql.exec("UPDATE connections SET status = 'needs_signin'");
      const seen = ctx.oauth.requests.length;
      const result = (await modernCall(harness, tool, {}, { url: true })).final?.result;
      expect(result?.resultType).toBe("input_required");
      expect(result?.inputRequests?.reconnect?.params?.url).toMatch(TICKET_URL);
      expect(ctx.oauth.requests.length).toBe(seen);
    });
  });

  it("[reconnect-modern-plain] 2026-07-28 without URL elicitation in _meta: the plain error with the command, and no link", async () => {
    await withOAuth(async (ctx) => {
      const { harness, tool } = await ready(ctx);
      endSignin(ctx);
      const reply = await modernCall(harness, tool, {}, { url: false });
      const result = reply.final?.result;
      expect(result?.resultType).not.toBe("input_required");
      expect(result?.isError).toBe(true);
      expect(text(result)).toContain("yugate connection signin oauthfix-work");
      expect(reply.text).not.toContain("/connections/signin?ticket");
      expect(tickets()).toEqual([]);
    });
  });

  it("[reconnect-2025-11-25-url] 2025-11-25 with URL elicitation declared at initialize: error -32042 with one URL elicitation", async () => {
    await withOAuth(async (ctx) => {
      const { harness, tool } = await ready(ctx);
      const session = await ctx.gw.session(harness, "2025-11-25", { urlElicitation: true });
      endSignin(ctx);
      const answer = await session.call(tool);
      expect(answer.error?.code).toBe(-32042);
      const data = answer.error?.data as { elicitations: Array<Record<string, any>> }; // eslint-disable-line @typescript-eslint/no-explicit-any
      expect(data.elicitations.length).toBe(1);
      expect(data.elicitations[0]).toMatchObject({ mode: "url" });
      expect(data.elicitations[0]?.url).toMatch(TICKET_URL);
      expect(typeof data.elicitations[0]?.elicitationId).toBe("string");
      expect(data.elicitations[0]?.message).toContain("oauthfix-work");
      expect(tickets()).toMatchObject([{ grant_id: harness.grantId, connection_id: ctx.connection("oauthfix-work").id }]);
    });
  });

  it("[reconnect-2025-11-25-plain] 2025-11-25 without URL elicitation at initialize: the plain error with the command, and no link", async () => {
    await withOAuth(async (ctx) => {
      const { harness, tool } = await ready(ctx);
      const session = await ctx.gw.session(harness, "2025-11-25");
      endSignin(ctx);
      const answer = await session.call(tool);
      expect(answer.error).toBeUndefined();
      expect(answer.result?.isError).toBe(true);
      expect(text(answer.result)).toContain("yugate connection signin oauthfix-work");
      expect(session.lastText()).not.toContain("/connections/signin?ticket");
      expect(tickets()).toEqual([]);
    });
  });

  it("[reconnect-2025-06-18] 2025-06-18 has no URL mode: the plain error with the command, even when URL elicitation was declared", async () => {
    await withOAuth(async (ctx) => {
      const { harness, tool } = await ready(ctx);
      const session = await ctx.gw.session(harness, "2025-06-18", { urlElicitation: true });
      endSignin(ctx);
      const answer = await session.call(tool);
      expect(answer.error).toBeUndefined();
      expect(answer.result?.isError).toBe(true);
      expect(text(answer.result)).toContain("yugate connection signin oauthfix-work");
      expect(session.lastText()).not.toContain("/connections/signin?ticket");
      expect(tickets()).toEqual([]);
    });
  });

  it("[reconnect-no-handshake] a 2025-era call with no remembered initialize gets the plain error", async () => {
    await withOAuth(async (ctx) => {
      const { tool } = await ready(ctx);
      const fresh = await ctx.gw.grant();
      endSignin(ctx);
      const reply = await fresh.rpc("tools/call", { name: tool, arguments: {} });
      expect(reply.final?.error).toBeUndefined();
      expect(text(reply.final?.result)).toContain("yugate connection signin oauthfix-work");
      expect(tickets()).toEqual([]);
    });
  });

  it("[reconnect-per-grant-caps] the remembered declaration is the grant's own: another grant that declared nothing gets no link", async () => {
    await withOAuth(async (ctx) => {
      const { harness, tool } = await ready(ctx);
      await ctx.gw.session(harness, "2025-11-25", { urlElicitation: true });
      const other = await ctx.gw.grant();
      await ctx.gw.session(other, "2025-11-25");
      endSignin(ctx);
      const answer = await (await ctx.gw.session(other, "2025-11-25")).call(tool);
      expect(answer.error).toBeUndefined();
      expect(tickets()).toEqual([]);
    });
  });
});

describe("what a link is for (criteria 10 and 11)", () => {
  it("[reconnect-foreign-profile] a harness of another profile that names the connection's tool gets 'unknown tool' and no link", async () => {
    await withOAuth(async (ctx) => {
      const { tool } = await ready(ctx);
      const personal = await ctx.gw.grant("personal");
      const session = await ctx.gw.session(personal, "2025-11-25", { urlElicitation: true });
      endSignin(ctx);
      const answer = await session.call(tool);
      expect(answer.error?.code).toBe(-32602);
      expect(answer.error?.message).toMatch(/unknown tool/i);
      expect(session.lastText()).not.toContain("ticket");
      const modern = await modernCall(personal, tool, {}, { url: true });
      expect(modern.final?.error?.code).toBe(-32602);
      expect(modern.text).not.toContain("ticket");
      expect(tickets()).toEqual([]);
    });
  });

  it("[reconnect-link-signs-in] the link opens the passkey page, then signs the connection in again, and the retry returns the account", async () => {
    await withOAuth(async (ctx) => {
      const { harness, tool } = await ready(ctx);
      endSignin(ctx);
      const first = (await modernCall(harness, tool, {}, { url: true })).final?.result;
      const url = first?.inputRequests?.reconnect?.params?.url as string;
      // The page names the connection and its upstream, and it starts nothing by itself.
      const page = await ctx.gw.owner.get(new URL(url).pathname + new URL(url).search);
      expect(page.status).toBe(200);
      const html = await page.text();
      expect(html).toContain("oauthfix-work");
      expect(html).toContain("https://oauthfix.test/mcp");
      expect(flowsOf(ctx)).toEqual([]);
      const started = await ctx.begin(url);
      expect(started.status, JSON.stringify(started.body)).toBe(200);
      expect(flowsOf(ctx).map((f) => ({ purpose: f.purpose, grant_id: f.grant_id }))).toEqual([{ purpose: "reconnect", grant_id: harness.grantId }]);
      expect((await ctx.finish(started.redirectTo as URL, WORK)).status).toBe(200);
      expect(ctx.connection("oauthfix-work").status).toBe("ready");
      // The retry, as the harness makes it: the state it was given and the answer to the elicitation.
      const retry = await modernCall(harness, tool, {}, { url: true, state: first?.requestState, responses: { reconnect: { action: "accept" } } });
      expect(retry.final?.error, retry.text).toBeUndefined();
      expect(accountOf({ result: retry.final?.result })).toBe(WORK);
      expect(retry.final?.result?.resultType).not.toBe("input_required");
    });
  });

  it("[reconnect-link-signs-in-2025] the same on 2025-11-25: follow the -32042 link, retry, and the account comes back", async () => {
    await withOAuth(async (ctx) => {
      const { harness, tool } = await ready(ctx);
      const session = await ctx.gw.session(harness, "2025-11-25", { urlElicitation: true });
      endSignin(ctx);
      const answer = await session.call(tool);
      const url = (answer.error?.data as { elicitations: Array<{ url: string }> }).elicitations[0]?.url as string;
      const started = await ctx.begin(url);
      expect((await ctx.finish(started.redirectTo as URL, PERSONAL)).status).toBe(200);
      expect(accountOf(await session.call(tool))).toBe(PERSONAL);
    });
  });

  it("[reconnect-ticket-single-use] a used link is refused: a second start makes no flow and the page says so", async () => {
    await withOAuth(async (ctx) => {
      const { harness, tool } = await ready(ctx);
      endSignin(ctx);
      const url = (await modernCall(harness, tool, {}, { url: true })).final?.result?.inputRequests?.reconnect?.params?.url as string;
      expect((await ctx.begin(url)).status).toBe(200);
      const again = await ctx.begin(url);
      expect(again.status).toBe(400);
      expect(again.redirectTo).toBeUndefined();
      expect(flowsOf(ctx).length).toBe(1);
      expect((await ctx.gw.owner.get(new URL(url).pathname + new URL(url).search)).status).toBe(400);
      expect(tickets()[0]?.used_at).not.toBeNull();
    });
  });

  it("[reconnect-ticket-expiry] a link lasts 10 minutes", async () => {
    await withOAuth(async (ctx) => {
      const { harness, tool } = await ready(ctx);
      endSignin(ctx);
      const url = (await modernCall(harness, tool, {}, { url: true })).final?.result?.inputRequests?.reconnect?.params?.url as string;
      ctx.gw.owner.state.storage.sql.exec("UPDATE tickets SET expires_at = ?", Date.now() - 1);
      expect((await ctx.begin(url)).status).toBe(400);
      expect(flowsOf(ctx)).toEqual([]);
    });
  });

  it("[reconnect-ticket-other-connection] a link works for its own connection only: it never starts a sign-in of another, and another's callback refuses its flow", async () => {
    await withOAuth(async (ctx) => {
      const { harness, tool } = await ready(ctx);
      await connect(ctx, "oauthfix-home", PERSONAL, {});
      const homeId = ctx.connection("oauthfix-home").id as string;
      endSignin(ctx);
      const url = (await modernCall(harness, tool, {}, { url: true })).final?.result?.inputRequests?.reconnect?.params?.url as string;
      const started = await ctx.begin(url);
      expect(flowsOf(ctx).map((f) => f.connection_id)).toEqual([ctx.connection("oauthfix-work").id]);
      expect(started.redirectTo?.searchParams.get("redirect_uri")).toBe(`https://gate.test/connections/callback/${ctx.connection("oauthfix-work").id}`);
      // Its flow, finished at the other connection's callback path, is refused and signs nothing in.
      const before = ctx.oauth.tokenRequests("authorization_code").length;
      const wrong = await ctx.finish(started.redirectTo as URL, WORK, { path: undefined, edit: (back) => { back.pathname = `/connections/callback/${homeId}`; } });
      expect(wrong.status).not.toBe(200);
      expect(ctx.oauth.tokenRequests("authorization_code").length).toBe(before);
      expect(ctx.connection("oauthfix-work").status).toBe("needs_signin");
    });
  });

  it("[reconnect-ticket-generation] a link made before a sign-in is stale after it", async () => {
    await withOAuth(async (ctx) => {
      const { harness, tool } = await ready(ctx);
      endSignin(ctx);
      const url = (await modernCall(harness, tool, {}, { url: true })).final?.result?.inputRequests?.reconnect?.params?.url as string;
      // The owner signs the connection in from the command line meanwhile.
      expect((await ctx.signIn("oauthfix-work", WORK)).status).toBe(200);
      expect((await ctx.begin(url)).status).toBe(400);
    });
  });

  it("[reconnect-ticket-grant-revoked] a link given to a grant that has since been revoked is refused", async () => {
    await withOAuth(async (ctx) => {
      const { harness, tool } = await ready(ctx);
      endSignin(ctx);
      const url = (await modernCall(harness, tool, {}, { url: true })).final?.result?.inputRequests?.reconnect?.params?.url as string;
      ctx.gw.owner.state.storage.sql.exec("UPDATE grant_meta SET revoked_at = ? WHERE grant_id = ?", Date.now(), harness.grantId);
      expect((await ctx.gw.owner.get(new URL(url).pathname + new URL(url).search)).status).toBe(400);
      expect((await ctx.begin(url)).status).toBe(400);
      expect(flowsOf(ctx)).toEqual([]);
    });
  });

  it("[reconnect-ticket-left-profile] a link for a connection that has left the grant's profile is refused", async () => {
    await withOAuth(async (ctx) => {
      const { harness, tool } = await ready(ctx);
      endSignin(ctx);
      const url = (await modernCall(harness, tool, {}, { url: true })).final?.result?.inputRequests?.reconnect?.params?.url as string;
      ctx.gw.owner.state.storage.sql.exec("DELETE FROM profile_connections WHERE profile_id = 'default'");
      expect((await ctx.begin(url)).status).toBe(400);
      expect(flowsOf(ctx)).toEqual([]);
    });
  });

  it("[reconnect-link-rate] a grant that keeps calling a dead connection gets the plain error, not a new link each time", async () => {
    await withOAuth(async (ctx) => {
      const { harness, tool } = await ready(ctx);
      endSignin(ctx);
      let links = 0;
      let plain = 0;
      for (let i = 0; i < 14; i++) {
        const result = (await modernCall(harness, tool, {}, { url: true })).final?.result;
        if (result?.resultType === "input_required") links++;
        else if (text(result).includes("yugate connection signin oauthfix-work")) plain++;
      }
      expect(links).toBeGreaterThan(0);
      expect(links).toBeLessThanOrEqual(10);
      expect(plain).toBe(14 - links);
      expect(tickets().length).toBe(links);
    });
  });
});

describe("requestState (criterion 10: a modified requestState is refused)", () => {
  const issue = async (ctx: Ctx) => {
    const { harness, tool } = await ready(ctx);
    endSignin(ctx);
    const first = (await modernCall(harness, tool, { a: 1 }, { url: true })).final?.result;
    return { harness, tool, state: first?.requestState as string };
  };
  // Changes the second-to-last character to a different one (never a no-op, whatever the state holds).
  const flip = (state: string) => `${state.slice(0, -2)}${state.at(-2) === "A" ? "B" : "A"}${state.slice(-1)}`;

  it("[reconnect-state-modified] a retry whose requestState was changed is refused, and sends nothing upstream", async () => {
    await withOAuth(async (ctx) => {
      const { harness, tool, state } = await issue(ctx);
      expect((await ctx.signIn("oauthfix-work", WORK)).status).toBe(200);
      const seen = ctx.oauth.mcp.of("tools/call").length;
      for (const bad of [flip(state), state.slice(1), `${state}x`, "", "not-a-state", state.replace(/^./, state[0] === "a" ? "b" : "a")]) {
        expect(bad, "a modified state differs from the issued one").not.toBe(state);
        const retry = await modernCall(harness, tool, { a: 1 }, { url: true, state: bad, responses: { reconnect: { action: "accept" } } });
        expect(retry.final?.error?.code, bad).toBe(-32602);
        expect(retry.final?.result).toBeUndefined();
      }
      expect(ctx.oauth.mcp.of("tools/call").length).toBe(seen);
      // The unchanged state is good.
      const good = await modernCall(harness, tool, { a: 1 }, { url: true, state, responses: { reconnect: { action: "accept" } } });
      expect(good.final?.error, good.text).toBeUndefined();
      expect(accountOf({ result: good.final?.result })).toBe(WORK);
    });
  });

  it("[reconnect-state-other-grant] a requestState made for one grant is refused for another", async () => {
    await withOAuth(async (ctx) => {
      const { tool, state } = await issue(ctx);
      const other = await ctx.gw.grant();
      expect((await ctx.signIn("oauthfix-work", WORK)).status).toBe(200);
      const retry = await modernCall(other, tool, { a: 1 }, { url: true, state, responses: { reconnect: { action: "accept" } } });
      expect(retry.final?.error?.code).toBe(-32602);
    });
  });

  it("[reconnect-state-other-call] a requestState made for one call is refused for another tool or other arguments", async () => {
    await withOAuth(async (ctx) => {
      const { harness, tool, state } = await issue(ctx);
      await connect(ctx, "oauthfix-home", PERSONAL, {});
      await (await ctx.gw.session(harness, "2025-11-25")).list();
      expect((await ctx.signIn("oauthfix-work", WORK)).status).toBe(200);
      const responses = { reconnect: { action: "accept" } };
      expect((await modernCall(harness, "oauthfix-home__whoami", { a: 1 }, { url: true, state, responses })).final?.error?.code).toBe(-32602);
      expect((await modernCall(harness, tool, { a: 2 }, { url: true, state, responses })).final?.error?.code).toBe(-32602);
    });
  });

  it("[reconnect-state-sealed] the state is sealed: not readable, bound to grant and call, and expires after 10 minutes", async () => {
    await withOAuth(async (ctx) => {
      const keks = environment(ctx);
      const payload = { grantId: "g".repeat(16), connectionId: "c".repeat(32), call: await callDigest("t__x", { a: 1 }), expiresAt: Date.now() + 10 * 60_000 };
      const state = await mintState(keks, payload);
      expect(state).not.toContain(payload.grantId);
      expect(state).not.toContain(payload.connectionId);
      expect(await readState(keks, payload.grantId, state)).toEqual(payload);
      expect(await readState(keks, "h".repeat(16), state)).toBeNull();
      expect(await readState(keks, payload.grantId, state, Date.now() + 10 * 60_000 + 1)).toBeNull();
      expect(await readState(keks, payload.grantId, flipBytes(state))).toBeNull();
      expect(await readState({}, payload.grantId, state)).toBeNull();
      expect(await callDigest("t__x", { a: 1 })).toBe(await callDigest("t__x", { a: 1 }));
      expect(await callDigest("t__x", { a: 1 })).not.toBe(await callDigest("t__x", { a: 2 }));
      expect(await callDigest("t__x", { a: 1, b: 2 })).toBe(await callDigest("t__x", { b: 2, a: 1 }));
    });
  });
});

const flipBytes = (state: string) => `${state.slice(0, 12)}${state[12] === "A" ? "B" : "A"}${state.slice(13)}`;
