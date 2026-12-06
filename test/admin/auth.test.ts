// Plan step 5, ADR-0002: admin sessions are their own system, accepted only by the admin API.
import { env } from "cloudflare:workers";
import { SELF } from "cloudflare:test";
import { getOAuthApi } from "@cloudflare/workers-oauth-provider";
import { describe, expect, it } from "vitest";
import { createAdminSession } from "../../src/admin/session";
import { recordApproval } from "../../src/authorize/grants";
import { SqliteKV } from "../../src/db/oauth-kv";
import { providerOptions } from "../../src/oauth/provider";
import { createSession, SESSION_COOKIE } from "../../src/passkeys/session";
import { ISSUER, UNKNOWN_TOKEN } from "../helpers";
import { fresh, MINUTE } from "./helpers";

const READS = ["/admin/profiles", "/admin/connections", "/admin/grants"];
const CHANGES = ["/admin/profiles", "/admin/profiles/add", "/admin/profiles/remove", "/admin/connections", "/admin/connections/preview", "/admin/connections/signin", "/admin/connections/tools", "/admin/connections/confirm", "/admin/grants/revoke"];

/** A real access token, issued by the library to a harness in this object. */
async function harnessToken(state: DurableObjectState, call: (r: Request) => Promise<Response>) {
  const redirect = "http://127.0.0.1:9999/callback";
  const post = (path: string, type: string, body: string) =>
    call(new Request(ISSUER + path, { method: "POST", headers: { "Content-Type": type }, body }));
  const registered = await post(
    "/register",
    "application/json",
    JSON.stringify({ redirect_uris: [redirect], token_endpoint_auth_method: "none" }),
  );
  const { client_id } = await registered.json<{ client_id: string }>();
  const verifier = "v".repeat(64);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  const challenge = btoa(String.fromCharCode(...digest)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  const libEnv = { ...env, OAUTH_KV: new SqliteKV(state.storage.sql) };
  const api = getOAuthApi(providerOptions(ISSUER), libEnv);
  const query = new URLSearchParams({
    response_type: "code", client_id, redirect_uri: redirect, scope: "mcp",
    code_challenge: challenge, code_challenge_method: "S256", resource: `${ISSUER}/mcp`,
  });
  const request = await api.parseAuthRequest(new Request(`${ISSUER}/authorize?${query}`));
  const { redirectTo } = await api.completeAuthorization({
    request, userId: "owner", scope: ["mcp"], metadata: { grantRef: "ref" }, props: { profileId: "default", grantRef: "ref" }, revokeExistingGrants: false,
  });
  // The approval record that `/token` requires; the consent route writes it in real life.
  const code = new URL(redirectTo).searchParams.get("code") ?? "";
  recordApproval(state.storage, {
    grantId: code.split(":")[1] ?? "", grantRef: "ref", clientId: client_id, profileId: "default",
    clientName: "test", redirectUri: redirect, registration: "dcr",
  }, []);
  const token = await post(
    "/token",
    "application/x-www-form-urlencoded",
    new URLSearchParams({
      grant_type: "authorization_code", client_id, redirect_uri: redirect, code_verifier: verifier,
      code: new URL(redirectTo).searchParams.get("code") ?? "",
    }).toString(),
  );
  return (await token.json<{ access_token: string }>()).access_token;
}

describe("admin sessions", () => {
  it("[admin-no-session] refuses every admin route without a live admin session", async () => {
    await fresh(async (admin, _instance, state) => {
      const browser = await createSession(state.storage.sql);
      for (const token of [null, "", `yga_${"x".repeat(43)}`, UNKNOWN_TOKEN, browser]) {
        for (const path of READS) expect([path, token, (await admin(path, undefined, token)).status]).toEqual([path, token, 401]);
        for (const path of CHANGES) expect([path, token, (await admin(path, {}, token)).status]).toEqual([path, token, 401]);
      }
      expect((await admin("/admin/profiles")).status).toBe(200);
      expect(SESSION_COOKIE).toBe("__Host-yg_b");
    });
  });

  it("[admin-harness-token] answers 401 to a harness's access token, which /mcp accepts", async () => {
    await fresh(async (admin, instance, state) => {
      const token = await harnessToken(state, (r) => instance.fetch(r));
      const mcp = await instance.fetch(
        new Request(`${ISSUER}/mcp`, {
          method: "POST",
          headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
        }),
      );
      expect(mcp.status).toBe(200); // Past the token check and the gateway's grant check.
      expect((await admin("/admin/profiles", undefined, token)).status).toBe(401);
      expect((await admin("/admin/profiles", { name: "work" }, token)).status).toBe(401);
    });
  });

  it("[admin-session-not-at-mcp] answers 401 to an admin session at /mcp, from the Worker and the object", async () => {
    await fresh(async (_admin, instance, state) => {
      const session = await createAdminSession(state.storage.sql);
      const request = () =>
        new Request(`${ISSUER}/mcp`, { method: "POST", headers: { Authorization: `Bearer ${session}` }, body: "{}" });
      expect((await instance.fetch(request())).status).toBe(401);
      expect((await SELF.fetch(request())).status).toBe(401);
    });
  });

  it("[admin-session-lifetime] ends a session after 15 idle minutes, and after 12 hours however busy", async () => {
    await fresh(async (admin, _instance, state) => {
      const sql = state.storage.sql;
      const at = async (age: number) => {
        const token = await createAdminSession(sql, Date.now() - age, Date.now() - age);
        return (await admin("/admin/profiles", undefined, token)).status;
      };
      expect(await at(14 * MINUTE)).toBe(200);
      expect(await at(15 * MINUTE + 1000)).toBe(401);
      for (const [age, status] of [[12 * 60 * MINUTE - MINUTE, 200], [12 * 60 * MINUTE + 1000, 401]] as const) {
        const token = await createAdminSession(sql, Date.now() - age, Date.now() - age);
        sql.exec("UPDATE admin_sessions SET expires_at = ?", Date.now() + MINUTE); // used all along
        expect([age, (await admin("/admin/profiles", undefined, token)).status]).toEqual([age, status]);
      }
    });
  });

  it("[admin-step-up] refuses a change 10 minutes after the passkey sign-in, and still allows reads", async () => {
    await fresh(async (admin, _instance, state) => {
      const sql = state.storage.sql;
      const stale = await createAdminSession(sql, Date.now() - 10 * MINUTE - 1000);
      for (const path of CHANGES) {
        const refused = await admin(path, { name: "work" }, stale);
        expect([path, refused.status, refused.body.error]).toEqual([path, 401, "step_up_required"]);
      }
      expect((await admin("/admin/profiles", undefined, stale)).status).toBe(200);
      const recent = await createAdminSession(sql, Date.now() - 9 * MINUTE);
      expect((await admin("/admin/profiles", { name: "work" }, recent)).status).toBe(201);
    });
  });
});
