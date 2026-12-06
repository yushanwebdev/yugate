// Plan step 6, ADR-0003 (criterion 3, criterion 10 token cases): durable revocation, its retry by
// the alarm, and what the alarm purges.
import { env } from "cloudflare:workers";
import { runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SqliteKV } from "../../src/db/oauth-kv";
import { revokeGrant } from "../../src/grants/revoke";
import { DAY, age, asOwner, keysOf, mcpStatus, meta, newGrant, refresh, rotate, rows, type Owner } from "../token/helpers";

afterEach(() => vi.restoreAllMocks());

const api = (owner: Owner) => (owner.instance as unknown as { oauthApi(): Parameters<typeof revokeGrant>[1] }).oauthApi();
/** The alarm as the platform runs it: the one that fired is no longer armed. */
const fire = async (owner: Owner) => {
  await owner.state.storage.deleteAlarm();
  await owner.instance.alarm();
};
const revoke = (owner: Owner, grantId: string, reason = "owner") =>
  revokeGrant(owner.state.storage, api(owner), grantId, reason);

/** Fills the grant's token keys: `count` access tokens, as the library stores them. */
function addTokens(owner: Owner, grantId: string, count: number) {
  const sql = owner.state.storage.sql;
  const expires = Math.floor(Date.now() / 1000) + 3600;
  for (let i = 0; i < count; i++) {
    sql.exec(
      "INSERT INTO oauth_kv (k, v, exp, meta) VALUES (?, '{}', ?, NULL)",
      `token:owner:${grantId}:${i.toString(16).padStart(64, "0")}`,
      expires,
    );
  }
}

describe("revoking a grant", () => {
  it("[grant-revoke-order] sets the marker before the library deletes anything, then cleans up", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const real = SqliteKV.prototype.delete;
      const seen: (number | null)[] = [];
      vi.spyOn(SqliteKV.prototype, "delete").mockImplementation(async function (this: SqliteKV, key) {
        seen.push(meta(owner, grant.grantId).revoked_at);
        return real.call(this, key);
      });
      expect(await revoke(owner, grant.grantId)).toBe("revoked");
      expect(seen.length).toBeGreaterThan(0);
      expect(seen.every((at) => at !== null)).toBe(true);
      const row = meta(owner, grant.grantId);
      expect([row.revoke_reason, row.cleanup_attempts]).toEqual(["owner", 0]);
      expect(row.cleanup_done_at).not.toBeNull();
      expect(keysOf(owner, grant.grantId)).toEqual([]);
      expect(await mcpStatus(owner, grant.tokens.access_token)).toBe(401);
      expect(rows(owner, "SELECT * FROM retired_refresh WHERE grant_id = ?", grant.grantId)).toEqual([]);
    });
  });

  it("[grant-revoke-twice] is harmless the second time, and says so", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      expect(await revoke(owner, grant.grantId)).toBe("revoked");
      const first = meta(owner, grant.grantId);
      expect(await revoke(owner, grant.grantId)).toBe("already_revoked");
      expect(meta(owner, grant.grantId)).toEqual(first);
      expect(await revoke(owner, "n".repeat(16))).toBe("unknown");
    });
  });

  it("[grant-revoke-failure] keeps refusing tokens when cleanup fails part-way, and the alarm finishes it", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      const next = await rotate(owner, grant, grant.tokens.refresh_token);
      const real = SqliteKV.prototype.delete;
      let deletes = 0;
      const failing = vi.spyOn(SqliteKV.prototype, "delete").mockImplementation(async function (this: SqliteKV, key) {
        if (++deletes > 1) throw new Error("injected: delete failed");
        return real.call(this, key);
      });
      expect(await revoke(owner, grant.grantId)).toBe("revoked");
      let row = meta(owner, grant.grantId);
      expect([row.cleanup_done_at, row.cleanup_attempts]).toEqual([null, 1]);
      expect(keysOf(owner, grant.grantId).length).toBeGreaterThan(0);
      // The marker is honoured by /token though the library's grant is still there.
      for (const token of [next.refresh_token, grant.tokens.refresh_token]) {
        expect((await refresh(owner, grant.clientId, token)).status).toBe(400);
      }
      // A retry is scheduled in about a minute.
      const at = await owner.state.storage.getAlarm();
      expect(at).not.toBeNull();
      expect((at as number) - Date.now()).toBeLessThanOrEqual(60_000);
      expect((at as number) - Date.now()).toBeGreaterThan(0);

      // The alarm fails the same way: attempts count up, the marker stays, the delay grows.
      await fire(owner);
      row = meta(owner, grant.grantId);
      expect([row.cleanup_done_at, row.cleanup_attempts]).toEqual([null, 2]);
      expect(((await owner.state.storage.getAlarm()) as number) - Date.now()).toBeGreaterThan(60_000);

      failing.mockRestore();
      await fire(owner);
      row = meta(owner, grant.grantId);
      expect(row.cleanup_done_at).not.toBeNull();
      expect(keysOf(owner, grant.grantId)).toEqual([]);
      expect(await mcpStatus(owner, next.access_token)).toBe(401);
    });
  });

  it("[grant-revoke-pages] deletes every token of a grant that has more than one page of them", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      addTokens(owner, grant.grantId, 2345);
      const mine = (id: string) => keysOf(owner, id).length;
      const other = await newGrant(owner);
      expect(mine(grant.grantId)).toBeGreaterThan(2345);
      expect(await revoke(owner, grant.grantId)).toBe("revoked");
      expect(keysOf(owner, grant.grantId)).toEqual([]);
      expect(meta(owner, grant.grantId).cleanup_done_at).not.toBeNull();
      // The neighbour's keys are untouched.
      expect(mine(other.grantId)).toBeGreaterThan(1);
      expect(await mcpStatus(owner, other.tokens.access_token)).toBe(200);
    });
  });

  it("[grant-revoke-pages-failure] finishes a revocation that failed on the second page of tokens", async () => {
    await asOwner(async (owner) => {
      const grant = await newGrant(owner);
      addTokens(owner, grant.grantId, 1500);
      const real = SqliteKV.prototype.list;
      let pages = 0;
      const failing = vi.spyOn(SqliteKV.prototype, "list").mockImplementation(async function (this: SqliteKV, options) {
        if (options?.prefix === `token:owner:${grant.grantId}:` && ++pages === 2) throw new Error("injected: list failed");
        return real.call(this, options);
      });
      await revoke(owner, grant.grantId);
      expect(meta(owner, grant.grantId).cleanup_done_at).toBeNull();
      expect(keysOf(owner, grant.grantId).length).toBeGreaterThan(0);
      expect((await refresh(owner, grant.clientId, grant.tokens.refresh_token)).status).toBe(400);
      failing.mockRestore();
      await fire(owner);
      expect(keysOf(owner, grant.grantId)).toEqual([]);
      expect(meta(owner, grant.grantId).cleanup_done_at).not.toBeNull();
    });
  });

  it("[grant-two-installs] leaves the other grant of the same client working", async () => {
    await asOwner(async (owner) => {
      const client = await owner.register("Shared client");
      const laptop = await newGrant(owner, client);
      const desktop = await newGrant(owner, client);
      expect(laptop.grantId).not.toBe(desktop.grantId);
      expect(await revoke(owner, laptop.grantId)).toBe("revoked");
      expect(await mcpStatus(owner, laptop.tokens.access_token)).toBe(401);
      expect((await refresh(owner, client, laptop.tokens.refresh_token)).status).toBe(400);
      expect(await mcpStatus(owner, desktop.tokens.access_token)).toBe(200);
      const next = await rotate(owner, desktop, desktop.tokens.refresh_token);
      expect(await mcpStatus(owner, next.access_token)).toBe(200);
      expect(meta(owner, desktop.grantId).revoked_at).toBeNull();
    });
  });
});

describe("the alarm", () => {
  /** A Dynamic Client Registration client record, registered `hours` ago. */
  function plantClient(owner: Owner, id: string, hours: number) {
    owner.state.storage.sql.exec(
      "INSERT INTO oauth_kv (k, v, exp, meta) VALUES (?, ?, NULL, NULL)",
      `client:${id}`,
      JSON.stringify({ clientId: id, redirectUris: ["http://127.0.0.1:1/cb"], registrationDate: Math.floor(Date.now() / 1000) - hours * 3600 }),
    );
  }
  const clients = (owner: Owner) =>
    rows<{ k: string }>(owner, "SELECT k FROM oauth_kv WHERE k LIKE 'client:%' ORDER BY k").map((r) => r.k.slice(7));

  it("[grant-alarm-purge] deletes registered clients that no grant refers to after 24 hours, and only those", async () => {
    await asOwner(async (owner) => {
      const approved = await newGrant(owner); // its client has a grant
      const revoked = await newGrant(owner);
      await revoke(owner, revoked.grantId);
      plantClient(owner, "old-unapproved", 25);
      plantClient(owner, "young-unapproved", 23);
      plantClient(owner, "old-in-flight", 30); // a grant in the library whose grant_meta is not written yet
      owner.state.storage.sql.exec(
        "INSERT INTO oauth_kv (k, v, exp, meta) VALUES ('grant:owner:inflightgrant0001', ?, NULL, NULL)",
        JSON.stringify({ clientId: "old-in-flight" }),
      );
      age(owner, approved.grantId, { created: 2 * DAY });
      age(owner, revoked.grantId, { created: 2 * DAY });
      owner.state.storage.sql.exec(
        "UPDATE oauth_kv SET v = json_set(v, '$.registrationDate', json_extract(v, '$.registrationDate') - 172800) WHERE k IN (?, ?)",
        `client:${approved.clientId}`, `client:${revoked.clientId}`,
      );
      await fire(owner);
      expect(clients(owner).sort()).toEqual(
        [approved.clientId, revoked.clientId, "old-in-flight", "young-unapproved"].sort(),
      );
    });
  });

  it("[grant-alarm-schedule] wakes for a client when it registers, a day later", async () => {
    await asOwner(async (owner) => {
      expect(await owner.state.storage.getAlarm()).toBeNull();
      await owner.register();
      const at = (await owner.state.storage.getAlarm()) as number;
      expect(at - Date.now()).toBeGreaterThan(23.9 * 3600_000);
      expect(at - Date.now()).toBeLessThanOrEqual(24 * 3600_000 + 120_000);
    });
  });

  it("[grant-alarm-expire] revokes and cleans up grants past their lifetime that nobody used again", async () => {
    await asOwner(async (owner) => {
      const idle = await newGrant(owner);
      const old = await newGrant(owner);
      const live = await newGrant(owner);
      age(owner, idle.grantId, { created: 31 * DAY, seen: 31 * DAY });
      age(owner, old.grantId, { created: 91 * DAY });
      owner.state.storage.sql.exec("UPDATE grant_meta SET last_seen_at = ? WHERE grant_id = ?", Date.now(), old.grantId);
      await fire(owner);
      for (const grant of [idle, old]) {
        expect([meta(owner, grant.grantId).revoke_reason, keysOf(owner, grant.grantId)]).toEqual(["expired", []]);
      }
      expect(meta(owner, live.grantId).revoked_at).toBeNull();
      expect(await mcpStatus(owner, live.tokens.access_token)).toBe(200);
    });
  });

  it("[grant-alarm-platform] runs when the platform fires the armed alarm", async () => {
    const stub = env.GATEWAY.get(env.GATEWAY.idFromName(crypto.randomUUID()));
    await runInDurableObject(stub, async (_instance, state) => {
      const registered = Math.floor(Date.now() / 1000) - 30 * 3600;
      state.storage.sql.exec(
        "INSERT INTO oauth_kv (k, v, exp, meta) VALUES ('client:old', ?, NULL, NULL)",
        JSON.stringify({ clientId: "old", registrationDate: registered }),
      );
      await state.storage.setAlarm(Date.now() + 1000);
    });
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    const left = await runInDurableObject(stub, async (_instance, state) =>
      state.storage.sql.exec("SELECT k FROM oauth_kv WHERE k LIKE 'client:%'").toArray(),
    );
    expect(left).toEqual([]);
    // Nothing else is waiting: the alarm is not armed again.
    expect(await runDurableObjectAlarm(stub)).toBe(false);
  });
});
