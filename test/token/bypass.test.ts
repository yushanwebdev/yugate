// Review round 1, findings A1 to A3: the /token wrapper is the only way to the library. A repeated or
// empty client parameter, a client that is not the grant's, and a refresh token of long ago.
import { afterEach, describe, expect, it, vi } from "vitest";
import { SqliteKV } from "../../src/db/oauth-kv";
import {
  DAY, age, asOwner, errorOf, keysOf, meta, newGrant, refresh, rotate, rows, tokenRequest, type Grant, type Owner,
} from "./helpers";

afterEach(() => vi.restoreAllMocks());

const CIMD = "https://cimd.test/slow.json";
const shaped = `owner:${"g".repeat(16)}:${"s".repeat(32)}`;

/** The raw body: a form with `client_id` empty first and the real one second, as the review reproduced. */
const doubled = (owner: Owner, clientId: string, token: string, extra = "") =>
  owner.instance.fetch(
    new Request("https://gate.test/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: `grant_type=refresh_token&client_id=&client_id=${encodeURIComponent(clientId)}&refresh_token=${encodeURIComponent(token)}${extra}`,
    }),
  );

const refused = async (response: Response) => [response.status, await errorOf(response)];

describe("repeated and empty client parameters", () => {
  it("[token-repeat-no-grant] refuses client_id= twice for a grant that does not exist, with no outbound request", async () => {
    await asOwner(async (owner) => {
      const spy = vi.spyOn(globalThis, "fetch");
      expect(await refused(await doubled(owner, CIMD, shaped))).toEqual([400, "invalid_request"]);
      expect(await refused(await doubled(owner, CIMD, "x"))).toEqual([400, "invalid_request"]);
      expect(spy).not.toHaveBeenCalled();
    });
  });

  it("[token-repeat-predecessor] never replays a replaced refresh token through client_id=&client_id=", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      await rotate(owner, grant, grant.tokens.refresh_token);
      const before = rows(owner, "SELECT * FROM retired_refresh").length;
      for (let i = 0; i < 3; i++) {
        expect(await refused(await doubled(owner, grant.clientId, grant.tokens.refresh_token))).toEqual([400, "invalid_request"]);
      }
      // Nothing was issued or recorded, and the honest replay still meets the reuse rule.
      expect(rows(owner, "SELECT * FROM retired_refresh")).toHaveLength(before);
      const again = await refresh(owner, grant.clientId, grant.tokens.refresh_token);
      expect(again.status).toBe(200); // the one retry the rule allows
      const second = await refresh(owner, grant.clientId, grant.tokens.refresh_token);
      expect([second.status, meta(owner, grant.grantId).revoke_reason]).toEqual([400, "refresh_reuse"]);
    });
  });

  it("[token-repeat-revoked] refuses client_id=&client_id= for a revoked grant whose cleanup failed", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      vi.spyOn(SqliteKV.prototype, "delete").mockRejectedValue(new Error("injected: delete failed"));
      owner.state.storage.sql.exec("UPDATE grant_meta SET revoked_at = ?, revoke_reason = 'owner' WHERE grant_id = ?", Date.now(), grant.grantId);
      expect(keysOf(owner, grant.grantId).length).toBeGreaterThan(0);
      expect(await refused(await doubled(owner, grant.clientId, grant.tokens.refresh_token))).toEqual([400, "invalid_request"]);
      expect((await refresh(owner, grant.clientId, grant.tokens.refresh_token)).status).toBe(400);
    });
  });

  it("[token-repeat-lifetime] refuses client_id=&client_id= for a grant 100 days old", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      age(owner, grant.grantId, { created: 100 * DAY, seen: 100 * DAY });
      expect(await refused(await doubled(owner, grant.clientId, grant.tokens.refresh_token))).toEqual([400, "invalid_request"]);
      expect(meta(owner, grant.grantId).revoked_at).toBeNull(); // not the wrapper's grant checks: the request is malformed
      const honest = await refresh(owner, grant.clientId, grant.tokens.refresh_token);
      expect([honest.status, meta(owner, grant.grantId).revoke_reason]).toEqual([400, "expired"]);
    });
  });

  it("[token-repeat-any] refuses any repeated parameter, an empty client-auth parameter and a client assertion alone", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const base = `grant_type=refresh_token&client_id=${grant.clientId}&refresh_token=${grant.tokens.refresh_token}`;
      const send = (body: string, headers: Record<string, string> = {}) =>
        owner.instance.fetch(
          new Request("https://gate.test/token", {
            method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded", ...headers }, body,
          }),
        );
      const bodies = [
        `${base}&foo=1&foo=2`, `${base}&resource=https://gate.test/mcp&resource=https://other.test/mcp`,
        `${base}&scope=mcp&scope=mcp`, `${base}&redirect_uri=a&redirect_uri=b`,
        `${base}&client_id=`, `${base}&client_secret=`, `${base}&client_assertion=`, `${base}&client_assertion_type=`,
      ];
      for (const body of bodies) expect([body, ...(await refused(await send(body)))]).toEqual([body, 400, "invalid_request"]);
      // An assertion that names no client is the library's to refuse: it has no client to look up either.
      const nameless = await send(`grant_type=refresh_token&client_assertion=a.b.c&client_assertion_type=x&refresh_token=${grant.tokens.refresh_token}`);
      expect(await refused(nameless)).toEqual([401, "invalid_client"]);
      const basic = `Basic ${btoa(`${grant.clientId}:`)}`;
      const both = await send(base, { Authorization: basic });
      expect(await refused(both)).toEqual([400, "invalid_request"]);
      const wrongType = await owner.instance.fetch(
        new Request("https://gate.test/token", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }),
      );
      expect(await refused(wrongType)).toEqual([400, "invalid_request"]);
      // None of it spent the token.
      expect(meta(owner, grant.grantId).rotated_at).toBeNull();
      expect((await refresh(owner, grant.clientId, grant.tokens.refresh_token)).status).toBe(200);
    });
  });
});

describe("the client of a token request", () => {
  it("[token-client-mismatch] refuses another client_id with no outbound request, for every kind of request", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const spy = vi.spyOn(globalThis, "fetch");
      const basic = { Authorization: `Basic ${btoa(`${encodeURIComponent(CIMD)}:`)}` };
      const answers = [
        await tokenRequest(owner, { grant_type: "refresh_token", client_id: CIMD, refresh_token: grant.tokens.refresh_token }),
        await tokenRequest(owner, { grant_type: "refresh_token", refresh_token: grant.tokens.refresh_token }, basic),
        await tokenRequest(owner, { grant_type: "authorization_code", client_id: CIMD, code: grant.tokens.access_token }),
        await tokenRequest(owner, { client_id: CIMD, token: grant.tokens.refresh_token }),
      ];
      expect(answers.map((r) => r.status)).toEqual([400, 400, 400, 200]);
      expect(await errorOf(answers[0] as Response)).toBe("invalid_grant");
      expect(spy).not.toHaveBeenCalled();
      // Nothing of the grant moved: it is live, unspent, and the revoke by a stranger did nothing.
      expect([meta(owner, grant.grantId).revoked_at, meta(owner, grant.grantId).rotated_at]).toEqual([null, null]);
      expect((await refresh(owner, grant.clientId, grant.tokens.refresh_token)).status).toBe(200);
    });
  });
});

describe("refresh history", () => {
  it("[token-refresh-history] revokes on the first refresh token after a dozen rotations", async () => {
    await asOwner(async (owner) => {
      const grant: Grant = await newGrant(owner);
      let current = grant.tokens;
      for (let i = 0; i < 12; i++) current = await rotate(owner, grant, current.refresh_token);
      expect(meta(owner, grant.grantId).revoked_at).toBeNull();
      const replay = await refresh(owner, grant.clientId, grant.tokens.refresh_token);
      expect([replay.status, await errorOf(replay)]).toEqual([400, "invalid_grant"]);
      expect(meta(owner, grant.grantId).revoke_reason).toBe("refresh_reuse");
      expect(keysOf(owner, grant.grantId)).toEqual([]);
      expect((await refresh(owner, grant.clientId, current.refresh_token)).status).toBe(400);
    });
  });
});
