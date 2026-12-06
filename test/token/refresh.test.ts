// Plan step 6, ADR-0006 (criteria 3 and 10, token cases): the refresh rule and the grant lifetimes.
import { describe, expect, it, vi } from "vitest";
import { ABSOLUTE_MS, IDLE_MS, endedBy } from "../../src/grants/lifetime";
import {
  DAY, MINUTE, age, asOwner, errorOf, keysOf, mcpStatus, meta, newGrant, redeemCode, refresh, approvedCode, rotate,
  revocation, tokenRequest, rows, type Grant, type Owner,
} from "./helpers";

/** The grant is revoked, every key of it is gone and neither of its tokens works. */
async function expectDead(owner: Owner, grant: Grant, ...tokens: { access_token: string; refresh_token: string }[]) {
  expect(meta(owner, grant.grantId).revoked_at).not.toBeNull();
  expect(keysOf(owner, grant.grantId)).toEqual([]);
  for (const token of tokens) {
    expect(await mcpStatus(owner, token.access_token)).toBe(401);
    expect((await refresh(owner, grant.clientId, token.refresh_token)).status).toBe(400);
  }
}

describe("refresh tokens", () => {
  it("[token-refresh-rotate] gives a new pair, keeps the profile and records the rotation", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const before = meta(owner, grant.grantId);
      const next = await rotate(owner, grant, grant.tokens.refresh_token);
      expect(next.refresh_token).not.toBe(grant.tokens.refresh_token);
      expect(next.scope).toBe("mcp");
      expect(await mcpStatus(owner, next.access_token)).toBe(200);
      const after = meta(owner, grant.grantId);
      expect([after.revoked_at, after.predecessor_used]).toEqual([null, 0]);
      expect(after.rotated_at).toBeGreaterThanOrEqual(before.created_at);
      expect(after.last_seen_at).toBe(after.rotated_at);
      expect(rows(owner, "SELECT token_hash FROM retired_refresh WHERE grant_id = ?", grant.grantId)).toHaveLength(1);
    });
  });

  it("[token-refresh-lost-response] accepts the replaced token once, then revokes on its second use", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const lost = await rotate(owner, grant, grant.tokens.refresh_token); // the response never arrived
      const retried = await rotate(owner, grant, grant.tokens.refresh_token);
      expect(await mcpStatus(owner, retried.access_token)).toBe(200);
      expect(meta(owner, grant.grantId).revoked_at).toBeNull();
      // The retry's successor works as the current token.
      const onward = await rotate(owner, grant, retried.refresh_token);
      expect(await mcpStatus(owner, onward.access_token)).toBe(200);
      // The replaced token a second time.
      const again = await refresh(owner, grant.clientId, grant.tokens.refresh_token);
      expect([again.status, await errorOf(again)]).toEqual([400, "invalid_grant"]);
      expect(meta(owner, grant.grantId).revoke_reason).toBe("refresh_reuse");
      await expectDead(owner, grant, grant.tokens, lost, retried, onward);
    });
  });

  it("[token-refresh-late] revokes when the replaced token comes after 10 minutes", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const next = await rotate(owner, grant, grant.tokens.refresh_token);
      age(owner, grant.grantId, { rotated: 9 * MINUTE });
      // Still inside the window: not spent here, so run the late case on a second grant.
      const other = await newGrant(owner);
      const second = await rotate(owner, other, other.tokens.refresh_token);
      age(owner, other.grantId, { rotated: 10 * MINUTE + 1000 });
      const late = await refresh(owner, other.clientId, other.tokens.refresh_token);
      expect([late.status, await errorOf(late)]).toEqual([400, "invalid_grant"]);
      expect(meta(owner, other.grantId).revoke_reason).toBe("refresh_reuse");
      await expectDead(owner, other, other.tokens, second);
      expect(meta(owner, grant.grantId).revoked_at).toBeNull();
      expect((await refresh(owner, grant.clientId, grant.tokens.refresh_token)).status).toBe(200);
      expect(next.refresh_token).toBeTruthy();
    });
  });

  it("[token-refresh-older] revokes when a token from two rotations ago is presented", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const one = await rotate(owner, grant, grant.tokens.refresh_token);
      const two = await rotate(owner, grant, one.refresh_token);
      const response = await refresh(owner, grant.clientId, grant.tokens.refresh_token);
      expect([response.status, await errorOf(response)]).toEqual([400, "invalid_grant"]);
      await expectDead(owner, grant, grant.tokens, one, two);
    });
  });

  it("[token-refresh-thief-first] revokes both when the harness uses its token after a thief used the old one", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const harness = await rotate(owner, grant, grant.tokens.refresh_token); // the harness rotated once
      const thief = await rotate(owner, grant, grant.tokens.refresh_token); // the thief replays the old one: once is allowed
      expect(await mcpStatus(owner, thief.access_token)).toBe(200);
      const response = await refresh(owner, grant.clientId, harness.refresh_token); // now the harness's current one
      expect([response.status, await errorOf(response)]).toEqual([400, "invalid_grant"]);
      await expectDead(owner, grant, grant.tokens, harness, thief);
    });
  });

  it("[token-refresh-thief-repeat] revokes on the thief's second replay, whatever the harness does between", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const harness = await rotate(owner, grant, grant.tokens.refresh_token);
      const thief = await rotate(owner, grant, grant.tokens.refresh_token);
      const second = await refresh(owner, grant.clientId, grant.tokens.refresh_token);
      expect(second.status).toBe(400);
      await expectDead(owner, grant, grant.tokens, harness, thief);
      // Nothing the thief or the harness holds mints anything any more.
      for (let i = 0; i < 3; i++) {
        expect((await refresh(owner, grant.clientId, grant.tokens.refresh_token)).status).toBe(400);
        expect((await refresh(owner, grant.clientId, thief.refresh_token)).status).toBe(400);
      }
      expect(keysOf(owner, grant.grantId)).toEqual([]);
    });
  });

  it("[token-refresh-thief-successor] revokes both when a thief's one retry meets the harness's next refresh", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const one = await rotate(owner, grant, grant.tokens.refresh_token);
      const two = await rotate(owner, grant, one.refresh_token); // the harness moved on
      const thief = await rotate(owner, grant, one.refresh_token); // the thief, with `one`: the replaced token, once
      expect(await mcpStatus(owner, thief.access_token)).toBe(200);
      const harness = await refresh(owner, grant.clientId, two.refresh_token);
      expect([harness.status, await errorOf(harness)]).toEqual([400, "invalid_grant"]);
      await expectDead(owner, grant, grant.tokens, one, two, thief);
    });
  });

  it("[token-refresh-guess] refuses a token that was never issued without revoking the grant", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const guess = `owner:${grant.grantId}:${"x".repeat(32)}`;
      const answered = await refresh(owner, grant.clientId, guess);
      expect([answered.status, await errorOf(answered)]).toEqual([400, "invalid_grant"]);
      expect(meta(owner, grant.grantId).revoked_at).toBeNull();
      expect((await refresh(owner, grant.clientId, grant.tokens.refresh_token)).status).toBe(200);
    });
  });

  it("[token-refresh-concurrent] serialises requests with one token: the replaced one is spent after one retry", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const answers = await Promise.all(
        [1, 2, 3].map(() => refresh(owner, grant.clientId, grant.tokens.refresh_token)),
      );
      expect(answers.map((r) => r.status).sort()).toEqual([200, 200, 400]);
      expect(meta(owner, grant.grantId).revoke_reason).toBe("refresh_reuse");
      expect(keysOf(owner, grant.grantId)).toEqual([]);
    });
  });

  it("[token-refresh-reach] refuses another resource, profile or scope without spending the token", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const refused = async (extra: Record<string, string>, error: string) => {
        const response = await refresh(owner, grant.clientId, grant.tokens.refresh_token, extra);
        expect([extra, response.status, await errorOf(response)]).toEqual([extra, 400, error]);
      };
      await refused({ resource: "https://evil.test/mcp" }, "invalid_target");
      await refused({ profile: "personal" }, "invalid_request");
      await refused({ scope: "profile:personal" }, "invalid_scope");
      await refused({ scope: "mcp profile:personal" }, "invalid_scope");
      expect(meta(owner, grant.grantId).revoked_at).toBeNull();
      expect(meta(owner, grant.grantId).rotated_at).toBeNull();
      // The same token, spent for what the grant covers.
      const next = await refresh(owner, grant.clientId, grant.tokens.refresh_token, {
        resource: "https://gate.test/mcp", scope: "mcp",
      });
      expect(next.status).toBe(200);
      expect(rows(owner, "SELECT profile_id FROM grant_meta WHERE grant_id = ?", grant.grantId)[0]).toEqual({ profile_id: "default" });
    });
  });
});

describe("grant lifetimes", () => {
  it("[token-lifetime-clock] ends a grant 90 days after approval or 30 days after last use, whichever is first", () => {
    const at = 1_000_000_000_000;
    const grant = (createdAt: number, lastSeenAt: number | null) => ({ createdAt, lastSeenAt });
    expect(ABSOLUTE_MS).toBe(90 * DAY);
    expect(IDLE_MS).toBe(30 * DAY);
    expect(endedBy(grant(at, null), at + 30 * DAY - 1)).toBeNull();
    expect(endedBy(grant(at, null), at + 30 * DAY)).toBe("idle");
    expect(endedBy(grant(at, at + 60 * DAY), at + 89 * DAY)).toBeNull();
    expect(endedBy(grant(at, at + 60 * DAY), at + 90 * DAY - 1)).toBeNull();
    expect(endedBy(grant(at, at + 89 * DAY), at + 90 * DAY)).toBe("absolute");
    // Both at once: the absolute limit is the one reported.
    expect(endedBy(grant(at, at), at + 91 * DAY)).toBe("absolute");
  });

  it("[token-lifetime-absolute] refuses and revokes a grant used 90 days after approval, however recently used", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const used = await rotate(owner, grant, grant.tokens.refresh_token);
      age(owner, grant.grantId, { created: 91 * DAY });
      owner.state.storage.sql.exec("UPDATE grant_meta SET last_seen_at = ? WHERE grant_id = ?", Date.now() - MINUTE, grant.grantId);
      const response = await refresh(owner, grant.clientId, used.refresh_token);
      expect([response.status, await errorOf(response)]).toEqual([400, "invalid_grant"]);
      expect(meta(owner, grant.grantId).revoke_reason).toBe("expired");
      await expectDead(owner, grant, grant.tokens, used);
    });
  });

  it("[token-lifetime-idle] refuses a grant 30 days after its last use, also one that was never refreshed", async () => {
    await asOwner(async (owner) => {
      const fresh = await newGrant(owner);
      age(owner, fresh.grantId, { created: 29 * DAY, seen: 29 * DAY });
      expect((await refresh(owner, fresh.clientId, fresh.tokens.refresh_token)).status).toBe(200);
      const idle = await newGrant(owner);
      age(owner, idle.grantId, { created: 31 * DAY, seen: 31 * DAY });
      const response = await refresh(owner, idle.clientId, idle.tokens.refresh_token);
      expect([response.status, await errorOf(response)]).toEqual([400, "invalid_grant"]);
      expect(meta(owner, idle.grantId).revoke_reason).toBe("expired");
      await expectDead(owner, idle, idle.tokens);
      // The 29-day-old grant was used just now: 30 days after that, not after approval.
      expect(meta(owner, fresh.grantId).last_seen_at).toBeGreaterThan(meta(owner, fresh.grantId).created_at);
    });
  });
});

describe("authorization codes", () => {
  it("[token-code-reuse] revokes the grant when its code is redeemed a second time", async () => {
    await asOwner(async (owner) => {
      const client = await owner.register();
      const code = await approvedCode(owner, client);
      const first = await redeemCode(owner, client, code);
      expect(first.status).toBe(200);
      const tokens = await first.json<{ access_token: string; refresh_token: string }>();
      const grantId = tokens.access_token.split(":")[1] as string;
      expect(meta(owner, grantId).last_seen_at).not.toBeNull();
      const second = await redeemCode(owner, client, code);
      expect([second.status, await errorOf(second)]).toEqual([400, "invalid_grant"]);
      expect(meta(owner, grantId).revoke_reason).toBe("code_reuse");
      expect(keysOf(owner, grantId)).toEqual([]);
      expect(await mcpStatus(owner, tokens.access_token)).toBe(401);
      expect((await refresh(owner, client, tokens.refresh_token)).status).toBe(400);
    });
  });

  it("[token-code-expired-grant] refuses a code of a revoked grant", async () => {
    await asOwner(async (owner) => {
      const client = await owner.register();
      const code = await approvedCode(owner, client);
      const grantId = code.split(":")[1] as string;
      owner.state.storage.sql.exec("UPDATE grant_meta SET revoked_at = ?, revoke_reason = 'owner' WHERE grant_id = ?", Date.now(), grantId);
      const response = await redeemCode(owner, client, code);
      expect([response.status, await errorOf(response)]).toEqual([400, "invalid_grant"]);
    });
  });
});

describe("what /token never does", () => {
  it("[token-no-lookup] looks no client up for a grant that does not exist, whatever the request", async () => {
    await asOwner(async (owner) => {
      const spy = vi.spyOn(globalThis, "fetch");
      const client = "https://cimd.test/slow.json";
      const shaped = `owner:${"g".repeat(16)}:${"s".repeat(32)}`;
      const answers = [
        await tokenRequest(owner, { grant_type: "refresh_token", client_id: client, refresh_token: shaped }),
        await tokenRequest(owner, { grant_type: "refresh_token", client_id: client, refresh_token: "x" }),
        await tokenRequest(owner, { grant_type: "authorization_code", client_id: client, code: shaped }),
        await tokenRequest(owner, { grant_type: "authorization_code", client_id: client, code: "x" }),
        await tokenRequest(owner, { grant_type: "client_credentials", client_id: client }),
        await tokenRequest(owner, { client_id: client }),
        await revocation(owner, client, shaped),
        await revocation(owner, client, "x"),
      ];
      expect(answers.map((r) => r.status)).toEqual([400, 400, 400, 400, 400, 400, 200, 200]);
      expect(await errorOf(answers[0] as Response)).toBe("invalid_grant");
      expect(await errorOf(answers[4] as Response)).toBe("unsupported_grant_type");
      expect(spy).not.toHaveBeenCalled();
      spy.mockRestore();
    });
  });

  it("[token-no-grant-meta] refuses a grant that has no grant_meta, the record of an approval", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      owner.state.storage.sql.exec("DELETE FROM grant_meta WHERE grant_id = ?", grant.grantId);
      const response = await refresh(owner, grant.clientId, grant.tokens.refresh_token);
      expect([response.status, await errorOf(response)]).toEqual([400, "invalid_grant"]);
    });
  });
});
