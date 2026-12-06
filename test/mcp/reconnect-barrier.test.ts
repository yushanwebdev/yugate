// Review round 1, B5: a link is never offered for a connection outside the grant's profile (criterion 11),
// including when the connection leaves the profile while its credential is being acquired.
import { describe, expect, it } from "vitest";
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
});
