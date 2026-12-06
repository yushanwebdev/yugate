// Plan step 6 (criterion 3): `yugate grant list` and `yugate grant revoke <id>` on the admin API.
import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { createAdminSession } from "../../src/admin/session";
import { createProfile } from "../../src/profiles/store";
import { ISSUER } from "../helpers";
import { DAY, age, asOwner, keysOf, mcpStatus, meta, newGrant, refresh } from "../token/helpers";
import { MINUTE } from "./helpers";

/** The admin API called as the owner's command line, from inside the owner's object. */
function cli(owner: Parameters<Parameters<typeof asOwner>[0]>[0]) {
  return async (path: string, body?: unknown, session?: string | null) => {
    const token = session === undefined ? await createAdminSession(owner.state.storage.sql) : session;
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (token !== null) headers.Authorization = `Bearer ${token}`;
    const response = await owner.instance.fetch(
      new Request(ISSUER + path, {
        method: body === undefined ? "GET" : "POST", headers, body: body === undefined ? undefined : JSON.stringify(body),
      }),
    );
    return { status: response.status, body: (await response.json().catch(() => ({}))) as Record<string, unknown> };
  };
}

describe("grant commands", () => {
  it("[admin-grants-list] lists each approval with its client, profile, times and state, and no secret", async () => {
    await asOwner(async (owner) => {
      createProfile(owner.state.storage.sql, "work");
      const first = await newGrant(owner);
      const second = await newGrant(owner, await owner.register("Second harness"), "default");
      await newGrant(owner, undefined, "default");
      age(owner, first.grantId, { created: 100 * DAY }); // past 90 days: ended
      owner.state.storage.sql.exec("UPDATE grant_meta SET revoked_at = ?, revoke_reason = 'owner' WHERE grant_id = ?", Date.now(), second.grantId);
      const { status, body } = await cli(owner)("/admin/grants");
      expect(status).toBe(200);
      const grants = body.grants as Record<string, unknown>[];
      expect(grants.map((g) => g.id)).toEqual(
        owner.state.storage.sql.exec<{ grant_id: string }>("SELECT grant_id FROM grant_meta ORDER BY created_at, rowid").toArray().map((r) => r.grant_id),
      );
      expect(grants.map((g) => g.status)).toEqual(["expired", "revoked", "active"]);
      expect(grants[1]).toMatchObject({
        id: second.grantId, clientId: second.clientId, clientName: "Second harness", registration: "dcr",
        profile: { id: "default", name: "default" }, revokeReason: "owner",
      });
      const active = grants[2] as Record<string, number | null>;
      expect(active.expiresAt).toBe((active.lastSeenAt as number) + 30 * DAY);
      expect(Object.keys(active).sort()).toEqual(
        ["clientId", "clientName", "cleanupPending", "createdAt", "expiresAt", "id", "lastSeenAt", "lastToolOkAt", "profile", "registration", "revokeReason", "revokedAt", "status"].sort(),
      );
      const text = JSON.stringify(body);
      for (const secret of [first.tokens.access_token, first.tokens.refresh_token, "encryptedProps", "grantRef"]) {
        expect(text).not.toContain(secret);
      }
    });
  });

  it("[admin-grants-revoke] revokes by the id in the body, at once, and twice is harmless", async () => {
    await asOwner(async (owner) => {
      const call = cli(owner);
      const kept = await newGrant(owner);
      const doomed = await newGrant(owner);
      const done = await call("/admin/grants/revoke", { id: doomed.grantId });
      expect([done.status, done.body]).toEqual([200, { id: doomed.grantId, status: "revoked" }]);
      expect(meta(owner, doomed.grantId).revoke_reason).toBe("owner");
      expect(keysOf(owner, doomed.grantId)).toEqual([]);
      expect(await mcpStatus(owner, doomed.tokens.access_token)).toBe(401);
      expect((await refresh(owner, doomed.clientId, doomed.tokens.refresh_token)).status).toBe(400);
      const again = await call("/admin/grants/revoke", { id: doomed.grantId });
      expect([again.status, again.body]).toEqual([200, { id: doomed.grantId, status: "already_revoked" }]);
      expect((await refresh(owner, kept.clientId, kept.tokens.refresh_token)).status).toBe(200);
      expect((await call("/admin/grants")).body.grants).toHaveLength(2);
    });
  });

  it("[admin-grants-input] refuses an unknown or malformed id", async () => {
    await asOwner(async (owner) => {
      const call = cli(owner);
      const grant = await newGrant(owner);
      expect((await call("/admin/grants/revoke", { id: "n".repeat(16) })).status).toBe(404);
      for (const id of [undefined, null, 7, "", "x".repeat(200), "../x", ["a"], { id: "a" }]) {
        const answer = await call("/admin/grants/revoke", { id });
        expect([id, answer.status, answer.body.error]).toEqual([id, 400, "invalid_id"]);
      }
      expect((await call("/admin/grants/revoke", [])).status).toBe(400);
      expect(meta(owner, grant.grantId).revoked_at).toBeNull();
    });
  });

  it("[admin-grants-step-up] needs a passkey sign-in in the last 10 minutes to revoke, not to list", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const stale = await createAdminSession(owner.state.storage.sql, Date.now() - 10 * MINUTE - 1000);
      const call = cli(owner);
      const refused = await call("/admin/grants/revoke", { id: grant.grantId }, stale);
      expect([refused.status, refused.body.error]).toEqual([401, "step_up_required"]);
      expect(meta(owner, grant.grantId).revoked_at).toBeNull();
      expect((await call("/admin/grants", undefined, stale)).status).toBe(200);
      const recent = await createAdminSession(owner.state.storage.sql, Date.now() - 9 * MINUTE);
      expect((await call("/admin/grants/revoke", { id: grant.grantId }, recent)).status).toBe(200);
    });
  });

  it("[admin-grants-auth] answers 401 to no session, a harness token and a browser session", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const call = cli(owner);
      for (const token of [null, "", grant.tokens.access_token, grant.tokens.refresh_token, owner.session]) {
        expect([token, (await call("/admin/grants", undefined, token)).status]).toEqual([token, 401]);
        expect([token, (await call("/admin/grants/revoke", { id: grant.grantId }, token)).status]).toEqual([token, 401]);
      }
      expect(meta(owner, grant.grantId).revoked_at).toBeNull();
    });
  });

  it("[admin-grants-exact-path] has no route that carries the id in the path", async () => {
    const id = "g".repeat(16);
    for (const method of ["GET", "DELETE", "POST"]) {
      const response = await SELF.fetch(new Request(`${ISSUER}/admin/grants/${id}`, { method }));
      expect([method, response.status]).toEqual([method, 404]);
    }
    expect((await SELF.fetch(new Request(`${ISSUER}/admin/grants/revoke`, { method: "DELETE" }))).status).toBe(405);
    // The session check is the object's: the Worker forwards, the object answers 401.
    expect((await SELF.fetch(new Request(`${ISSUER}/admin/grants`))).status).toBe(401);
  });
});
