// Review round 1, B7 (criterion 6): an OAuth connection is saved in no profile. The owner sees its tools
// after signing in, and it joins profiles only when they confirm.
import { describe, expect, it } from "vitest";
import { PRE, rows, withOAuth, type Ctx } from "./helpers";

const LABEL = "oauthfix-work";
const members = (label: string) =>
  rows<{ name: string }>(
    "SELECT p.name FROM profile_connections pc JOIN profiles p ON p.id = pc.profile_id JOIN connections c ON c.id = pc.connection_id WHERE c.label = ? ORDER BY p.name",
    label,
  ).map((r) => r.name);

async function register(ctx: Ctx, extra: Record<string, unknown> = {}) {
  ctx.oauth.preRegister(PRE.id, PRE.secret, "https://gate.test/connections/callback");
  return ctx.admin("/admin/connections", { label: LABEL, url: ctx.oauth.resource, auth: "oauth", oauthClientId: PRE.id, clientSecret: PRE.secret, ...extra });
}

describe("a pending OAuth connection (criterion 6)", () => {
  it("[connect-oauth-pending] is in no profile and in no tool list until the owner confirms its tools", async () => {
    await withOAuth(async (ctx) => {
      const added = await register(ctx);
      expect(added.status, JSON.stringify(added.body)).toBe(201);
      expect(added.body).toMatchObject({ label: LABEL, profiles: [], status: "needs_signin" });
      expect(members(LABEL)).toEqual([]);
      expect((await ctx.signIn(LABEL, "work")).status).toBe(200);

      const session = await ctx.gw.session(await ctx.gw.grant(), "2025-11-25");
      expect((await session.list()).tools.map((t) => t.name).filter((n) => n.startsWith(LABEL))).toEqual([]);
      expect((await session.call(`${LABEL}__whoami`)).error?.code).toBe(-32602);

      // The owner sees the tools, and who else is in the profile, and the connection is still in no profile.
      const preview = await ctx.admin("/admin/connections/tools", { label: LABEL });
      expect(preview.status, JSON.stringify(preview.body)).toBe(200);
      expect(preview.body.tools.map((t: { name: string }) => t.name)).toContain(`${LABEL}__whoami`);
      expect(preview.body.profiles).toEqual([{ name: "default", connections: [] }]);
      expect(members(LABEL)).toEqual([]);
      expect((await session.list()).tools.map((t) => t.name).filter((n) => n.startsWith(LABEL))).toEqual([]);

      const confirmed = await ctx.admin("/admin/connections/confirm", { label: LABEL });
      expect(confirmed.status).toBe(200);
      expect(confirmed.body).toEqual({ label: LABEL, profiles: ["default"] });
      expect(members(LABEL)).toEqual(["default"]);
      expect((await session.list()).tools.map((t) => t.name)).toContain(`${LABEL}__whoami`);
      expect((await session.call(`${LABEL}__whoami`)).result?.structuredContent).toEqual({ account: "work" });
    });
  });

  it("[connect-oauth-confirm-needs-signin] the tools and the confirmation both wait for the sign-in", async () => {
    await withOAuth(async (ctx) => {
      await register(ctx);
      for (const path of ["/admin/connections/tools", "/admin/connections/confirm"]) {
        const answer = await ctx.admin(path, { label: LABEL });
        expect([path, answer.status, answer.body.error]).toEqual([path, 409, "needs_signin"]);
      }
      expect(members(LABEL)).toEqual([]);
    });
  });

  it("[connect-oauth-confirm-profiles] joins the named profiles, and refuses an unknown profile or connection with no change", async () => {
    await withOAuth(async (ctx) => {
      await ctx.admin("/admin/profiles", { name: "work" });
      await register(ctx);
      expect((await ctx.signIn(LABEL, "work")).status).toBe(200);
      const refused = [
        [{ label: LABEL, profiles: ["work", "nope"] }, "unknown_profile"],
        [{ label: "nope" }, "unknown_connection"],
        [{ label: "Bad Label" }, "invalid"],
      ] as const;
      for (const [body, error] of refused) {
        const answer = await ctx.admin("/admin/connections/confirm", body);
        expect([answer.status >= 400, answer.body.error]).toEqual([true, error]);
      }
      expect(members(LABEL)).toEqual([]);
      expect((await ctx.admin("/admin/connections/confirm", { label: LABEL, profiles: ["work"] })).body.profiles).toEqual(["work"]);
      expect(members(LABEL)).toEqual(["work"]);
    });
  });
});
