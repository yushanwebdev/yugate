// Plan step 6: the wrapper covers the library's own revocation requests (RFC 7009) and a revoke
// that arrives while a token request is in flight.
import { afterEach, describe, expect, it, vi } from "vitest";
import { SqliteKV } from "../../src/db/oauth-kv";
import { asOwner, keysOf, mcpStatus, meta, newGrant, refresh, revocation, rotate } from "./helpers";

afterEach(() => vi.restoreAllMocks());

describe("revocation requests at /token", () => {
  it("[token-revoke-refresh] marks the grant revoked when its client revokes the refresh token", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const response = await revocation(owner, grant.clientId, grant.tokens.refresh_token, "refresh_token");
      expect(response.status).toBe(200);
      expect(meta(owner, grant.grantId).revoke_reason).toBe("client_revoked");
      expect(meta(owner, grant.grantId).cleanup_done_at).not.toBeNull();
      expect(keysOf(owner, grant.grantId)).toEqual([]);
      expect(await mcpStatus(owner, grant.tokens.access_token)).toBe(401);
    });
  });

  it("[token-revoke-access] revokes one access token and leaves the grant alone", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const next = await rotate(owner, grant, grant.tokens.refresh_token);
      expect((await revocation(owner, grant.clientId, grant.tokens.access_token)).status).toBe(200);
      expect(await mcpStatus(owner, grant.tokens.access_token)).toBe(401);
      expect(await mcpStatus(owner, next.access_token)).toBe(501);
      expect(meta(owner, grant.grantId).revoked_at).toBeNull();
      expect((await refresh(owner, grant.clientId, next.refresh_token)).status).toBe(200);
    });
  });

  it("[token-revoke-foreign] ignores a revocation by another client or of a token nobody issued", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const other = await owner.register("Other harness");
      expect((await revocation(owner, other, grant.tokens.refresh_token)).status).toBe(200);
      expect((await revocation(owner, grant.clientId, `owner:${grant.grantId}:${"z".repeat(32)}`)).status).toBe(200);
      expect(meta(owner, grant.grantId).revoked_at).toBeNull();
      expect((await refresh(owner, grant.clientId, grant.tokens.refresh_token)).status).toBe(200);
    });
  });

  it("[token-revoke-failure] stays revoked when the library fails half-way through its cleanup", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const next = await rotate(owner, grant, grant.tokens.refresh_token);
      const real = SqliteKV.prototype.delete;
      let deletes = 0;
      vi.spyOn(SqliteKV.prototype, "delete").mockImplementation(async function (this: SqliteKV, key) {
        if (++deletes > 1) throw new Error("injected: delete failed");
        return real.call(this, key);
      });
      expect((await revocation(owner, grant.clientId, next.refresh_token, "refresh_token")).status).toBe(200);
      const row = meta(owner, grant.grantId);
      expect([row.revoke_reason, row.cleanup_done_at]).toEqual(["client_revoked", null]);
      expect(keysOf(owner, grant.grantId).length).toBeGreaterThan(0);
      // Nothing that is left mints a token.
      expect((await refresh(owner, grant.clientId, next.refresh_token)).status).toBe(400);
      expect((await refresh(owner, grant.clientId, grant.tokens.refresh_token)).status).toBe(400);
    });
  });
});

describe("a revoke during a token request", () => {
  it("[token-post-check] discards the tokens a refresh was issuing and cleans up again", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const real = SqliteKV.prototype.put;
      let revoked = false;
      // The owner revokes between the library's two writes: the marker lands, the new token follows.
      vi.spyOn(SqliteKV.prototype, "put").mockImplementation(async function (this: SqliteKV, key, value, options) {
        if (key.startsWith("token:") && !revoked) {
          revoked = true;
          owner.state.storage.sql.exec("UPDATE grant_meta SET revoked_at = ?, revoke_reason = 'owner' WHERE grant_id = ?", Date.now(), grant.grantId);
        }
        return real.call(this, key, value, options);
      });
      const response = await refresh(owner, grant.clientId, grant.tokens.refresh_token);
      expect(revoked).toBe(true);
      expect(response.status).toBe(400);
      expect(keysOf(owner, grant.grantId)).toEqual([]);
      expect(meta(owner, grant.grantId).cleanup_done_at).not.toBeNull();
    });
  });
});
