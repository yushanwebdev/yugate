// Review round 1, B7 and round 2, B'1 (criterion 6): an OAuth connection is saved in no profile. The owner sees
// its tools after signing in, and it joins the profiles named when it was added only with the single-use
// preview token that sight produced, and only while what they saw still holds.
import { describe, expect, it, vi } from "vitest";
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

      expect(typeof preview.body.previewToken).toBe("string");
      const confirmed = await ctx.admin("/admin/connections/confirm", { label: LABEL, previewToken: preview.body.previewToken });
      expect(confirmed.status, JSON.stringify(confirmed.body)).toBe(200);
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

  it("[connect-oauth-confirm-profiles] joins the profiles named at add time and no other, and refuses an unknown profile or connection with no change", async () => {
    await withOAuth(async (ctx) => {
      await ctx.admin("/admin/profiles", { name: "work" });
      await register(ctx, { profiles: ["work"] });
      expect((await ctx.signIn(LABEL, "work")).status).toBe(200);
      const refused = [
        ["/admin/connections/tools", { label: LABEL, profiles: ["work", "nope"] }, "unknown_profile"],
        ["/admin/connections/tools", { label: LABEL, profiles: ["default"] }, "profiles_changed"],
        ["/admin/connections/tools", { label: "nope" }, "unknown_connection"],
        ["/admin/connections/confirm", { label: "nope", previewToken: "x" }, "unknown_connection"],
        ["/admin/connections/confirm", { label: "Bad Label", previewToken: "x" }, "invalid"],
      ] as const;
      for (const [path, body, error] of refused) {
        const answer = await ctx.admin(path, body);
        expect([path, answer.status >= 400, answer.body.error]).toEqual([path, true, error]);
      }
      expect(members(LABEL)).toEqual([]);
      const preview = await ctx.admin("/admin/connections/tools", { label: LABEL });
      expect(preview.body.profiles.map((p: { name: string }) => p.name)).toEqual(["work"]);
      const confirmed = await ctx.admin("/admin/connections/confirm", { label: LABEL, previewToken: preview.body.previewToken });
      expect(confirmed.body.profiles).toEqual(["work"]);
      expect(members(LABEL)).toEqual(["work"]);
    });
  });

  it("[connect-oauth-intended-profiles] add --profile work, then the sign-in link, then the confirmation: it lands in work only", async () => {
    await withOAuth(async (ctx) => {
      await ctx.admin("/admin/profiles", { name: "work" });
      const added = await register(ctx, { profiles: ["work"] });
      expect(added.body).toMatchObject({ profiles: [], status: "needs_signin" });
      const link = await ctx.admin("/admin/connections/signin", { label: LABEL });
      expect(link.body.pendingProfiles).toEqual(["work"]);
      expect((await ctx.signIn(LABEL, "work")).status).toBe(200);
      // The confirmation names no profile (a bare `yugate connection confirm <label>`): the intended ones apply.
      const preview = await ctx.admin("/admin/connections/tools", { label: LABEL });
      expect(preview.body.profiles.map((p: { name: string }) => p.name)).toEqual(["work"]);
      expect((await ctx.admin("/admin/connections/confirm", { label: LABEL, previewToken: preview.body.previewToken })).status).toBe(200);
      expect(members(LABEL)).toEqual(["work"]);
      // Not pending any more: the sign-in link no longer offers a confirmation.
      expect((await ctx.admin("/admin/connections/signin", { label: LABEL })).body.pendingProfiles).toBeNull();
    });
  });

  it("[connect-oauth-confirm-needs-preview] a confirmation without the preview token, or with another one, is refused and changes nothing", async () => {
    await withOAuth(async (ctx) => {
      await register(ctx);
      expect((await ctx.signIn(LABEL, "work")).status).toBe(200);
      for (const body of [{ label: LABEL }, { label: LABEL, previewToken: "made-up" }, { label: LABEL, previewToken: 7 }]) {
        const answer = await ctx.admin("/admin/connections/confirm", body);
        expect([answer.status, answer.body.error]).toEqual([409, "preview_required"]);
      }
      expect(members(LABEL)).toEqual([]);
      // A token is for one connection, and spent by its first use.
      ctx.oauth.preRegister("second-client", "second-secret", "https://gate.test/connections/callback");
      const second = await ctx.admin("/admin/connections", { label: "oauthfix-two", url: ctx.oauth.resource, auth: "oauth", oauthClientId: "second-client", clientSecret: "second-secret" });
      expect(second.status).toBe(201);
      expect((await ctx.signIn("oauthfix-two", "home")).status).toBe(200);
      const mine = (await ctx.admin("/admin/connections/tools", { label: LABEL })).body.previewToken;
      const theirs = (await ctx.admin("/admin/connections/tools", { label: "oauthfix-two" })).body.previewToken;
      expect((await ctx.admin("/admin/connections/confirm", { label: LABEL, previewToken: theirs })).body.error).toBe("preview_required");
      expect((await ctx.admin("/admin/connections/confirm", { label: LABEL, previewToken: mine })).status).toBe(200);
      expect((await ctx.admin("/admin/connections/confirm", { label: LABEL, previewToken: mine })).status).toBe(409);
      expect(members("oauthfix-two")).toEqual([]);
      // A token ends after 5 minutes.
      const late = (await ctx.admin("/admin/connections/tools", { label: "oauthfix-two" })).body.previewToken;
      expect(Math.abs((rows<{ expires_at: number }>("SELECT expires_at FROM preview_tokens")[0]?.expires_at ?? 0) - Date.now() - 5 * 60_000)).toBeLessThan(5_000);
      ctx.gw.owner.state.storage.sql.exec("UPDATE preview_tokens SET expires_at = ?", Date.now() - 1);
      expect((await ctx.admin("/admin/connections/confirm", { label: "oauthfix-two", previewToken: late })).body.error).toBe("preview_required");
      expect(members("oauthfix-two")).toEqual([]);
    });
  });

  it("[connect-oauth-pending-no-profile-add] no way of adding a pending connection to a profile exists, the profile-add route and a raw insert included", async () => {
    await withOAuth(async (ctx) => {
      await register(ctx);
      expect((await ctx.signIn(LABEL, "work")).status).toBe(200);
      const answer = await ctx.admin("/admin/profiles/add", { profile: "default", connection: LABEL });
      expect([answer.status, answer.body.error]).toEqual([409, "pending_confirmation"]);
      expect(() =>
        ctx.gw.owner.state.storage.sql.exec(
          "INSERT INTO profile_connections (profile_id, connection_id) SELECT p.id, c.id FROM profiles p, connections c WHERE p.name = 'default' AND c.label = ?",
          LABEL,
        ),
      ).toThrow(/pending/i);
      expect(members(LABEL)).toEqual([]);
      const session = await ctx.gw.session(await ctx.gw.grant(), "2025-11-25");
      expect((await session.list()).tools.map((t) => t.name).filter((n) => n.startsWith(LABEL))).toEqual([]);
    });
  });

  it("[connect-oauth-confirm-catalog-changed] the upstream's tools changed after the preview: the confirmation is refused, and a new preview confirms", async () => {
    await withOAuth(async (ctx) => {
      await register(ctx);
      expect((await ctx.signIn(LABEL, "work")).status).toBe(200);
      const seen = await ctx.admin("/admin/connections/tools", { label: LABEL });
      ctx.oauth.mcp.extraTools = ["surprise"];
      const late = await ctx.admin("/admin/connections/confirm", { label: LABEL, previewToken: seen.body.previewToken });
      expect([late.status, late.body.error]).toEqual([409, "preview_changed"]);
      expect(members(LABEL)).toEqual([]);
      const again = await ctx.admin("/admin/connections/tools", { label: LABEL });
      expect(again.body.tools.map((t: { name: string }) => t.name)).toContain(`${LABEL}__surprise`);
      expect((await ctx.admin("/admin/connections/confirm", { label: LABEL, previewToken: again.body.previewToken })).status).toBe(200);
      expect(members(LABEL)).toEqual(["default"]);
    });
  });

  // Review round 3, R3-1: the preview and the confirmation read the upstream, never the in-memory catalog.
  describe.each([
    ["no ttlMs from the upstream (60 s default)", { stripTtl: true, legacyOnly: true, ttlMs: undefined }],
    ["a positive ttlMs", { stripTtl: false, legacyOnly: false, ttlMs: 3_600_000 }],
  ] as const)("with %s", (_title, config) => {
    // An upstream of the 2025 era gives no ttlMs; the clients and catalogs made at sign-in are dropped.
    const configure = (ctx: Ctx) => {
      Object.assign(ctx.oauth.mcp, config);
      ctx.gw.owner.instance.mcp.catalogs.clear();
      ctx.gw.owner.instance.mcp.clients.clear();
    };
    const names = (answer: { body: Record<string, any> }) => answer.body.tools.map((t: { name: string }) => t.name); // eslint-disable-line @typescript-eslint/no-explicit-any

    it("[connect-oauth-confirm-catalog-fresh] the tools shown twice within the TTL are the upstream's current list", async () => {
      await withOAuth(async (ctx) => {
        await register(ctx);
        expect((await ctx.signIn(LABEL, "work")).status).toBe(200);
        configure(ctx);
        const first = await ctx.admin("/admin/connections/tools", { label: LABEL });
        expect(names(first)).not.toContain(`${LABEL}__surprise`);
        ctx.oauth.mcp.extraTools = ["surprise"];
        const second = await ctx.admin("/admin/connections/tools", { label: LABEL });
        expect(names(second)).toContain(`${LABEL}__surprise`);
      });
    });

    it("[connect-oauth-confirm-catalog-changed-ttl] the catalog changed upstream within its TTL after the preview: the confirmation is refused", async () => {
      await withOAuth(async (ctx) => {
        await register(ctx);
        expect((await ctx.signIn(LABEL, "work")).status).toBe(200);
        configure(ctx);
        const seen = await ctx.admin("/admin/connections/tools", { label: LABEL });
        ctx.oauth.mcp.extraTools = ["surprise"];
        const late = await ctx.admin("/admin/connections/confirm", { label: LABEL, previewToken: seen.body.previewToken });
        expect([late.status, late.body.error]).toEqual([409, "preview_changed"]);
        expect(members(LABEL)).toEqual([]);
      });
    });

    it("[connect-oauth-confirm-catalog-upstream-down] an upstream that cannot be listed refuses the preview and the confirmation, whatever is cached", async () => {
      await withOAuth(async (ctx) => {
        await register(ctx);
        expect((await ctx.signIn(LABEL, "work")).status).toBe(200);
        configure(ctx);
        const seen = await ctx.admin("/admin/connections/tools", { label: LABEL });
        expect(seen.status).toBe(200);
        ctx.oauth.mcp.failList = 500;
        for (const [path, body] of [
          ["/admin/connections/tools", { label: LABEL }],
          ["/admin/connections/confirm", { label: LABEL, previewToken: seen.body.previewToken }],
        ] as const) {
          const answer = await ctx.admin(path, body);
          expect([path, answer.status, answer.body.error]).toEqual([path, 502, "upstream_failed"]);
        }
        expect(members(LABEL)).toEqual([]);
      });
    });
  });

  // Review round 3, R3-2: the profiles shown and the profiles the token is bound to are one snapshot.
  describe("a membership change while the preview token is being hashed", () => {
    /** Holds the hash that follows the catalog's (the preview token's) until `release`; `reached` resolves when it waits. */
    function holdTokenHash() {
      let release = () => {};
      let reach = () => {};
      const reached = new Promise<void>((resolve) => (reach = resolve));
      const open = new Promise<void>((resolve) => (release = resolve));
      const real = crypto.subtle.digest.bind(crypto.subtle);
      let afterCatalog = false;
      const spy = vi.spyOn(crypto.subtle, "digest").mockImplementation(async (algorithm, data) => {
        const text = ArrayBuffer.isView(data) ? new TextDecoder().decode(data as Uint8Array) : "";
        if (afterCatalog) {
          afterCatalog = false;
          reach();
          await open;
        } else if (text.startsWith("[") && text.includes("__whoami") && text.includes("__described")) {
          afterCatalog = true;
        }
        return real(algorithm, data);
      });
      return { reached, release: () => release(), restore: () => spy.mockRestore() };
    }

    it("[connect-oauth-preview-snapshot] the shown profiles are the ones the token binds: a revert afterwards confirms what the owner saw, and no other", async () => {
      await withOAuth(async (ctx) => {
        await register(ctx);
        expect((await ctx.signIn(LABEL, "work")).status).toBe(200);
        const hold = holdTokenHash();
        try {
          const pending = ctx.admin("/admin/connections/tools", { label: LABEL });
          await hold.reached;
          await ctx.gw.connect("someone-else");
          hold.release();
          const seen = await pending;
          expect(seen.status).toBe(200);
          expect(seen.body.profiles).toEqual([{ name: "default", connections: [] }]);
          ctx.gw.owner.state.storage.sql.exec("DELETE FROM profile_connections WHERE connection_id IN (SELECT id FROM connections WHERE label = 'someone-else')");
          const confirmed = await ctx.admin("/admin/connections/confirm", { label: LABEL, previewToken: seen.body.previewToken });
          expect(confirmed.status, JSON.stringify(confirmed.body)).toBe(200);
        } finally {
          hold.restore();
        }
      });
    });

    it("[connect-oauth-preview-snapshot-changed] the change stays: the confirmation is refused", async () => {
      await withOAuth(async (ctx) => {
        await register(ctx);
        expect((await ctx.signIn(LABEL, "work")).status).toBe(200);
        const hold = holdTokenHash();
        try {
          const pending = ctx.admin("/admin/connections/tools", { label: LABEL });
          await hold.reached;
          await ctx.gw.connect("someone-else");
          hold.release();
          const seen = await pending;
          const late = await ctx.admin("/admin/connections/confirm", { label: LABEL, previewToken: seen.body.previewToken });
          expect([late.status, late.body.error]).toEqual([409, "preview_changed"]);
          expect(members(LABEL)).toEqual([]);
        } finally {
          hold.restore();
        }
      });
    });
  });

  it("[connect-oauth-profiles-malformed] a `profiles` that is not a list is refused with 400 by the tools and the confirmation, and changes nothing", async () => {
    await withOAuth(async (ctx) => {
      await register(ctx);
      expect((await ctx.signIn(LABEL, "work")).status).toBe(200);
      for (const path of ["/admin/connections/tools", "/admin/connections/confirm"]) {
        for (const profiles of ["default", { name: "default" }, 7, null]) {
          const answer = await ctx.admin(path, { label: LABEL, profiles, previewToken: "x" });
          expect([path, JSON.stringify(profiles), answer.status, answer.body.error]).toEqual([path, JSON.stringify(profiles), 400, "invalid"]);
        }
      }
      expect(members(LABEL)).toEqual([]);
    });
  });

  it("[connect-oauth-confirm-profiles-changed] who else is in the profile changed after the preview: the confirmation is refused", async () => {
    await withOAuth(async (ctx) => {
      await register(ctx);
      expect((await ctx.signIn(LABEL, "work")).status).toBe(200);
      const seen = await ctx.admin("/admin/connections/tools", { label: LABEL });
      expect(seen.body.profiles).toEqual([{ name: "default", connections: [] }]);
      await ctx.gw.connect("someone-else");
      const late = await ctx.admin("/admin/connections/confirm", { label: LABEL, previewToken: seen.body.previewToken });
      expect([late.status, late.body.error]).toEqual([409, "preview_changed"]);
      expect(members(LABEL)).toEqual([]);
    });
  });
});
