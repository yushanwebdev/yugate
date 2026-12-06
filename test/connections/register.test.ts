// Plan step 8: how yugate becomes a client of an OAuth upstream, and how the owner starts a sign-in
// (criterion 6; ADR-0012). Order: pre-registered client, then yugate's per-connection Client ID
// Metadata Document, then Dynamic Client Registration with the per-connection callback, then an error.
import { describe, expect, it } from "vitest";
import { chooseRegistration } from "../../src/connections/register";
import { ISSUER } from "../helpers";
import { PRE, rows, withOAuth } from "./helpers";

describe("registration order (criterion 6, ADR-0012)", () => {
  it("[oauth-register-order] pre-registered, then Client ID Metadata Document on an HTTPS issuer, then Dynamic Client Registration, then none", () => {
    expect(chooseRegistration({ preRegistered: true, cimd: true, dcr: true, issuerHttps: true })).toBe("pre");
    expect(chooseRegistration({ preRegistered: false, cimd: true, dcr: true, issuerHttps: true })).toBe("cimd");
    expect(chooseRegistration({ preRegistered: false, cimd: true, dcr: true, issuerHttps: false })).toBe("dcr");
    expect(chooseRegistration({ preRegistered: false, cimd: false, dcr: true, issuerHttps: true })).toBe("dcr");
    expect(chooseRegistration({ preRegistered: false, cimd: true, dcr: false, issuerHttps: false })).toBeNull();
    expect(chooseRegistration({ preRegistered: false, cimd: false, dcr: false, issuerHttps: true })).toBeNull();
  });

  it("[oauth-register-pre] a pre-registered client is used as given: its secret stored sealed, nothing registered", async () => {
    await withOAuth(async (ctx) => {
      const added = await ctx.add("oauthfix-work", { oauthClientId: PRE.id, clientSecret: PRE.secret });
      expect(added.status).toBe(201);
      expect(ctx.connection("oauthfix-work")).toMatchObject({
        auth_kind: "oauth", status: "needs_signin", generation: 1, registration: "pre", oauth_client_id: PRE.id,
        issuer: "https://oauthfix.test", authorization_endpoint: "https://oauthfix.test/authorize",
        token_endpoint: "https://oauthfix.test/token", token_auth_method: "client_secret_basic",
        redirect_uri: `${ISSUER}/connections/callback/${added.id}`, resource: "https://oauthfix.test/mcp", iss_advertised: 1,
      });
      expect(ctx.oauth.requests.some((r) => r.path === "/register")).toBe(false);
      expect(rows("SELECT kind FROM credentials WHERE connection_id = ?", added.id)).toEqual([{ kind: "client_secret" }]);
      expect(JSON.stringify(rows("SELECT * FROM credentials"))).not.toContain(PRE.secret);
      // It joined `default`, like any connection.
      expect(rows("SELECT profile_id FROM profile_connections WHERE connection_id = ?", added.id)).toEqual([{ profile_id: "default" }]);
    });
  });

  it("[oauth-register-pre-public] a pre-registered client with no secret is a public client", async () => {
    await withOAuth(async (ctx) => {
      ctx.oauth.preRegister("public-client", undefined, "https://gate.test/connections/callback");
      const added = await ctx.add("oauthfix-work", { oauthClientId: "public-client" });
      expect(added.status).toBe(201);
      expect(ctx.connection("oauthfix-work")).toMatchObject({ registration: "pre", token_auth_method: "none" });
      expect(rows("SELECT kind FROM credentials WHERE connection_id = ?", added.id)).toEqual([]);
    });
  });

  it("[oauth-register-cimd] an upstream that supports Client ID Metadata Documents is given yugate's per-connection document", async () => {
    await withOAuth(async (ctx) => {
      ctx.oauth.cimd = true;
      const added = await ctx.add("oauthfix-work");
      expect(added.status).toBe(201);
      const documentUrl = `${ISSUER}/oauth/client/${added.id}.json`;
      expect(ctx.connection("oauthfix-work")).toMatchObject({ registration: "cimd", oauth_client_id: documentUrl, token_auth_method: "none" });
      expect(ctx.oauth.requests.some((r) => r.path === "/register")).toBe(false);
      expect(rows("SELECT kind FROM credentials WHERE connection_id = ?", added.id)).toEqual([]);
      const served = await ctx.gw.owner.get(`/oauth/client/${added.id}.json`, { cookies: false });
      expect(served.status).toBe(200);
      expect(served.headers.get("Content-Type")).toContain("application/json");
      expect(await served.json()).toEqual({
        client_id: documentUrl, client_name: "yugate (oauthfix-work)", redirect_uris: [`${ISSUER}/connections/callback/${added.id}`],
        grant_types: ["authorization_code", "refresh_token"], response_types: ["code"], token_endpoint_auth_method: "none",
      });
    });
  });

  it("[oauth-cimd-document-scope] the document exists only for a connection registered that way", async () => {
    await withOAuth(async (ctx) => {
      ctx.oauth.preRegister(PRE.id, PRE.secret, "https://gate.test/connections/callback");
      const pre = await ctx.add("oauthfix-work", { oauthClientId: PRE.id, clientSecret: PRE.secret });
      const dcr = await ctx.add("oauthfix-personal");
      for (const path of [`/oauth/client/${pre.id}.json`, `/oauth/client/${dcr.id}.json`, `/oauth/client/${"0".repeat(32)}.json`, "/oauth/client/x.json"]) {
        expect((await ctx.gw.owner.get(path, { cookies: false })).status).toBe(404);
      }
    });
  });

  it("[oauth-register-dcr] otherwise yugate registers by Dynamic Client Registration with the per-connection callback", async () => {
    await withOAuth(async (ctx) => {
      const added = await ctx.add("oauthfix-work");
      expect(added.status).toBe(201);
      const row = ctx.connection("oauthfix-work");
      expect(row).toMatchObject({ registration: "dcr", token_auth_method: "client_secret_basic" });
      const [client] = [...ctx.oauth.clients];
      expect(client?.[0]).toBe(row.oauth_client_id);
      expect(client?.[1].redirectUris).toEqual([`${ISSUER}/connections/callback/${added.id}`]);
      const registration = ctx.oauth.requests.filter((r) => r.path === "/register");
      expect(registration.length).toBe(1);
      expect(registration[0]?.authorization).toBeNull();
      // The secret the upstream issued is stored sealed, like any credential.
      expect(rows("SELECT kind FROM credentials WHERE connection_id = ?", added.id)).toEqual([{ kind: "client_secret" }]);
      expect(JSON.stringify(rows("SELECT * FROM credentials"))).not.toContain(client?.[1].secret as string);
      // Two connections to one upstream register twice, each with its own callback.
      const second = await ctx.add("oauthfix-personal");
      expect(second.status).toBe(201);
      expect(ctx.oauth.clients.size).toBe(2);
      expect(ctx.connection("oauthfix-personal").oauth_client_id).not.toBe(row.oauth_client_id);
    });
  });

  it("[oauth-register-none] an upstream with no way to register is refused, and nothing is saved", async () => {
    await withOAuth(async (ctx) => {
      ctx.oauth.dcr = false;
      const added = await ctx.add("oauthfix-work");
      expect(added.status).toBe(400);
      expect(added.body.error).toBe("no_registration");
      expect(rows("SELECT 1 FROM connections")).toEqual([]);
    });
  });

  it("[oauth-discovery-failed] an upstream without OAuth metadata is refused, and nothing is saved", async () => {
    await withOAuth(async (ctx) => {
      ctx.oauth.noMetadata = true;
      const added = await ctx.add("oauthfix-work");
      expect(added.status).toBe(502);
      expect(added.body.error).toBe("discovery_failed");
      expect(rows("SELECT 1 FROM connections")).toEqual([]);
    });
  });

  it("[oauth-discovery-anonymous] discovery sends only GETs, and no credential", async () => {
    await withOAuth(async (ctx) => {
      await ctx.add("oauthfix-work");
      const discovery = ctx.oauth.requests.filter((r) => r.path.startsWith("/.well-known/"));
      expect(discovery.length).toBeGreaterThanOrEqual(2);
      expect(discovery.every((r) => r.method === "GET" && r.authorization === null)).toBe(true);
    });
  });

  it("[oauth-register-no-kek] a client secret is refused while the gateway has no key to seal it with", async () => {
    await withOAuth(async (ctx) => {
      const holder = ctx.gw.owner.instance as unknown as { env: Record<string, unknown> };
      delete holder.env.YUGATE_KEK_K1;
      ctx.oauth.preRegister(PRE.id, PRE.secret, "https://gate.test/connections/callback");
      const added = await ctx.add("oauthfix-work", { oauthClientId: PRE.id, clientSecret: PRE.secret });
      expect(added.status).toBe(503);
      expect(added.body.error).toBe("kek_missing");
      expect(rows("SELECT 1 FROM connections")).toEqual([]);
    });
  });

  it("[oauth-preview] the preview shows the issuer and how yugate would register, and registers nothing", async () => {
    await withOAuth(async (ctx) => {
      const shown = await ctx.admin("/admin/connections/preview", { label: "oauthfix-work", url: ctx.oauth.resource, auth: "oauth" });
      expect(shown.status).toBe(200);
      expect(shown.body.tools).toEqual([]);
      expect(shown.body.oauth).toEqual({ issuer: "https://oauthfix.test", registration: "dcr", issAdvertised: true });
      expect(ctx.oauth.requests.some((r) => r.path === "/register" || r.path === "/token")).toBe(false);
      expect(rows("SELECT 1 FROM connections")).toEqual([]);
      ctx.oauth.cimd = true;
      expect((await ctx.admin("/admin/connections/preview", { label: "oauthfix-work", url: ctx.oauth.resource, auth: "oauth" })).body.oauth.registration).toBe("cimd");
    });
  });

  it("[oauth-list] the connection list says which connection needs signing in, and shows no credential", async () => {
    await withOAuth(async (ctx) => {
      await ctx.add("oauthfix-work");
      const before = await ctx.admin("/admin/connections");
      expect(before.body.connections).toEqual([
        { label: "oauthfix-work", url: ctx.oauth.resource, auth: "oauth", status: "needs_signin", profiles: ["default"] },
      ]);
      expect((await ctx.signIn("oauthfix-work", "work")).status).toBe(200);
      const after = await ctx.admin("/admin/connections");
      expect(after.body.connections[0].status).toBe("ready");
      expect(JSON.stringify(after.body)).not.toContain(ctx.oauth.accessTokenOf("work"));
    });
  });
});

describe("the admin route that issues a sign-in ticket (criterion 6; ADR-0002, ADR-0012)", () => {
  it("[oauth-admin-signin] needs an admin session fresh enough to change things, and answers a link", async () => {
    await withOAuth(async (ctx) => {
      await ctx.add("oauthfix-work");
      expect((await ctx.admin("/admin/connections/signin", { label: "oauthfix-work" }, null)).status).toBe(401);
      expect((await ctx.admin("/admin/connections/signin", { label: "oauthfix-work" }, "yga_" + "x".repeat(43))).status).toBe(401);
      // A harness token is no admin session.
      const harness = await ctx.gw.grant();
      expect((await ctx.admin("/admin/connections/signin", { label: "oauthfix-work" }, harness.token)).status).toBe(401);
      expect(rows("SELECT 1 FROM tickets")).toEqual([]);

      const answer = await ctx.admin("/admin/connections/signin", { label: "oauthfix-work" });
      expect(answer.status).toBe(200);
      const url = new URL(answer.body.url);
      expect(`${url.origin}${url.pathname}`).toBe(`${ISSUER}/connections/signin`);
      expect(url.searchParams.get("ticket")).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(Math.abs(answer.body.expiresAt - Date.now() - 5 * 60_000)).toBeLessThan(5_000);
      expect(answer.headers.get("Cache-Control")).toBe("no-store");
      // Only the hash of the ticket is kept.
      expect(JSON.stringify(rows("SELECT * FROM tickets"))).not.toContain(url.searchParams.get("ticket") as string);
    });
  });

  it("[oauth-admin-signin-stale] a passkey sign-in older than 10 minutes is asked again", async () => {
    await withOAuth(async (ctx) => {
      await ctx.add("oauthfix-work");
      ctx.gw.owner.state.storage.sql.exec("UPDATE admin_sessions SET auth_at = ?", Date.now() - 11 * 60_000);
      const answer = await ctx.admin("/admin/connections/signin", { label: "oauthfix-work" });
      expect(answer.status).toBe(401);
      expect(answer.body.error).toBe("step_up_required");
    });
  });

  it("[oauth-admin-signin-target] an unknown label, or a connection that has no OAuth, gets no ticket", async () => {
    await withOAuth(async (ctx) => {
      await ctx.add("oauthfix-work");
      const keyed = await ctx.gw.connect("keyfix");
      void keyed;
      expect((await ctx.admin("/admin/connections/signin", { label: "nothing" })).status).toBe(404);
      expect((await ctx.admin("/admin/connections/signin", { label: "keyfix" })).body.error).toBe("not_oauth");
      expect((await ctx.admin("/admin/connections/signin", {})).status).toBe(400);
      expect((await ctx.admin("/admin/connections/signin", { label: 5 })).status).toBe(400);
      expect(rows("SELECT 1 FROM tickets")).toEqual([]);
    });
  });
});
