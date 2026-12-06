// Review round 1, B5: a link is never offered for a connection outside the grant's profile (criterion 11),
// including when the connection leaves the profile while its credential is being acquired.
import { CLIENT_CAPABILITIES_META_KEY, CLIENT_INFO_META_KEY, PROTOCOL_VERSION_META_KEY } from "@modelcontextprotocol/server";
import { describe, expect, it, vi } from "vitest";
import { markRevoked } from "../../src/grants/revoke";
import { Unavailable, type CredentialProvider } from "../../src/mcp/credentials";
import { PRE, rows, withOAuth, type Ctx } from "../connections/helpers";

const LABEL = "oauthfix-work";

async function ready(ctx: Ctx) {
  ctx.oauth.preRegister(PRE.id, PRE.secret, "https://gate.test/connections/callback");
  const added = await ctx.add(LABEL, { oauthClientId: PRE.id, clientSecret: PRE.secret });
  expect(added.status, JSON.stringify(added.body)).toBe(201);
  expect((await ctx.signIn(LABEL, "work")).status).toBe(200);
  const harness = await ctx.gw.grant();
  const session = await ctx.gw.session(harness, "2025-11-25", { urlElicitation: true });
  await session.list();
  return { harness, session };
}

/** An `acquire` that waits, then fails as an ended sign-in does. */
function failingAfterHold(ctx: Ctx) {
  const state = ctx.gw.owner.instance.mcp;
  let release = () => {};
  let reach = () => {};
  const reached = new Promise<void>((resolve) => (reach = resolve));
  const open = new Promise<void>((resolve) => (release = resolve));
  const provider: CredentialProvider = {
    async acquire() {
      reach();
      await open;
      throw new Unavailable(LABEL, "needs_signin");
    },
  };
  state.credentials = provider;
  return { reached, release: () => release() };
}

const ticketCount = () => rows("SELECT 1 FROM tickets WHERE purpose = 'reconnect'").length;

describe("no reconnect link for a connection outside the profile (criterion 11)", () => {
  it("[reconnect-barrier-removed] the connection leaves the profile while its credential is acquired: unknown tool, and no ticket row", async () => {
    await withOAuth(async (ctx) => {
      const { session } = await ready(ctx);
      const hold = failingAfterHold(ctx);
      const pending = session.call(`${LABEL}__whoami`);
      await hold.reached;
      ctx.gw.owner.state.storage.sql.exec("DELETE FROM profile_connections WHERE profile_id = 'default'");
      hold.release();
      const { result, error } = await pending;
      expect(result).toBeUndefined();
      expect(error?.code).toBe(-32602);
      expect(JSON.stringify(error)).not.toContain("ticket=");
      expect(ticketCount()).toBe(0);
    });
  });

  it("[reconnect-barrier-revoked] the grant is revoked while its credential is acquired: unknown tool, and no ticket row", async () => {
    await withOAuth(async (ctx) => {
      const { harness, session } = await ready(ctx);
      const hold = failingAfterHold(ctx);
      const pending = session.call(`${LABEL}__whoami`);
      await hold.reached;
      markRevoked(ctx.gw.owner.state.storage.sql, harness.grantId, "owner");
      hold.release();
      const { result, error } = await pending;
      expect(result).toBeUndefined();
      expect(error?.code).toBe(-32602);
      expect(ticketCount()).toBe(0);
    });
  });

  it("[reconnect-barrier-allowed] with nothing changed meanwhile, the same failure offers the link", async () => {
    await withOAuth(async (ctx) => {
      const { session } = await ready(ctx);
      const hold = failingAfterHold(ctx);
      const pending = session.call(`${LABEL}__whoami`);
      await hold.reached;
      hold.release();
      const { error } = await pending;
      expect(error?.code).toBe(-32042);
      expect(ticketCount()).toBe(1);
    });
  });
  it("[reconnect-barrier-ticket-insert] the connection leaves the profile while the ticket is being made (the state sealed, the link hashed): no row, no link, unknown tool", async () => {
    await withOAuth(async (ctx) => {
      ctx.oauth.preRegister(PRE.id, PRE.secret, "https://gate.test/connections/callback");
      expect((await ctx.add(LABEL, { oauthClientId: PRE.id, clientSecret: PRE.secret })).status).toBe(201);
      expect((await ctx.signIn(LABEL, "work")).status).toBe(200);
      const harness = await ctx.gw.grant();
      await (await ctx.gw.session(harness, "2025-11-25")).list();
      // The credential is gone after the first check: the call ends in the reconnect answer.
      ctx.gw.owner.state.storage.sql.exec("UPDATE connections SET status = 'needs_signin'");
      // The seal of `requestState` is the first await after the last check; the call stops there.
      const real = crypto.subtle.encrypt.bind(crypto.subtle);
      let reach = () => {};
      let release = () => {};
      const reached = new Promise<void>((resolve) => (reach = resolve));
      const open = new Promise<void>((resolve) => (release = resolve));
      const spy = vi.spyOn(crypto.subtle, "encrypt").mockImplementation(async (...args: Parameters<typeof real>) => {
        reach();
        await open;
        return real(...args);
      });
      try {
        const name = `${LABEL}__whoami`;
        const meta = {
          [PROTOCOL_VERSION_META_KEY]: "2026-07-28",
          [CLIENT_INFO_META_KEY]: { name: "harness", version: "1.0.0" },
          [CLIENT_CAPABILITIES_META_KEY]: { elicitation: { url: {} } },
        };
        const pending = harness.rpc("tools/call", { name, arguments: {}, _meta: meta }, { headers: { "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": name } });
        await reached;
        ctx.gw.owner.state.storage.sql.exec("DELETE FROM profile_connections WHERE profile_id = 'default'");
        release();
        const reply = await pending;
        expect(reply.text).not.toContain("ticket=");
        expect(reply.final?.result).toBeUndefined();
        expect(reply.final?.error?.code).toBe(-32602);
        expect(ticketCount()).toBe(0);
      } finally {
        spy.mockRestore();
      }
    });
  });
});
