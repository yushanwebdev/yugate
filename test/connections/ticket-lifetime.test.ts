// Review round 3, R3-4 (criteria 3, 10 and 11): a reconnect link is given to a grant, so it is good only while
// that grant is within the 90-day and 30-day limits the authorization point applies, at issue, at lookup and at
// claim, with no wait for the alarm to mark the grant revoked.
import { describe, expect, it } from "vitest";
import { ABSOLUTE_MS, IDLE_MS, endedBy, grantLiveSql } from "../../src/grants/lifetime";
import { claimTicket, findTicket, issueTicket } from "../../src/connections/tickets";
import { sha256Hex } from "../../src/passkeys/session";
import { stillAllowed } from "../../src/mcp/authorize";
import { PRE, withOAuth, type Ctx } from "./helpers";

const LABEL = "oauthfix-work";
const ISSUER = new URL("https://gate.test");

async function ready(ctx: Ctx) {
  ctx.oauth.preRegister(PRE.id, PRE.secret, "https://gate.test/connections/callback");
  const added = await ctx.add(LABEL, { oauthClientId: PRE.id, clientSecret: PRE.secret });
  expect((await ctx.signIn(LABEL, "work")).status).toBe(200);
  const harness = await ctx.gw.grant();
  const sql = ctx.gw.owner.state.storage.sql;
  const [grant] = sql.exec<{ created_at: number }>("SELECT created_at FROM grant_meta WHERE grant_id = ?", harness.grantId).toArray();
  const generation = (ctx.connection(LABEL).generation as number) ?? 0;
  const request = { purpose: "reconnect", connectionId: added.id, grantId: harness.grantId, generation } as const;
  return { sql, createdAt: grant?.created_at ?? 0, request, grantId: harness.grantId };
}

const hashOf = async (url: string) => sha256Hex(new URL(url).searchParams.get("ticket") as string);

describe("a reconnect link and the grant's lifetime (criterion 11)", () => {
  it("[reconnect-ticket-lifetime-absolute] no link at the 90-day limit, and one issued just before it cannot be claimed just after", async () => {
    await withOAuth(async (ctx) => {
      const { sql, createdAt, request } = await ready(ctx);
      const limit = createdAt + ABSOLUTE_MS;
      // The grant is kept busy, so only the absolute limit is in play; the alarm has not run (revoked_at stays null).
      sql.exec("UPDATE grant_meta SET last_seen_at = ?", limit - 1);
      expect(await issueTicket(sql, ISSUER, request, limit)).toBeNull();
      const issued = await issueTicket(sql, ISSUER, request, limit - 1);
      expect(issued).not.toBeNull();
      const hash = await hashOf(issued?.url as string);
      expect(findTicket(sql, hash, limit - 1)?.grantId).toBe(request.grantId);
      expect(findTicket(sql, hash, limit)).toBeNull();
      expect(claimTicket(sql, hash, limit)).toBeNull();
      // Still unspent, and good again for no one: the same grant cannot claim it later either.
      expect(claimTicket(sql, hash, limit + 1)).toBeNull();
      expect(sql.exec("SELECT used_at FROM tickets WHERE ticket_hash = ?", hash).toArray()[0]?.used_at).toBeNull();
    });
  });

  it("[reconnect-ticket-lifetime-idle] no link at the 30-day idle limit, and one issued just before it cannot be claimed just after", async () => {
    await withOAuth(async (ctx) => {
      const { sql, createdAt, request } = await ready(ctx);
      const seen = createdAt + 5 * 24 * 60 * 60_000;
      sql.exec("UPDATE grant_meta SET last_seen_at = ?", seen);
      const limit = seen + IDLE_MS;
      expect(await issueTicket(sql, ISSUER, request, limit)).toBeNull();
      const issued = await issueTicket(sql, ISSUER, request, limit - 1);
      expect(issued).not.toBeNull();
      const hash = await hashOf(issued?.url as string);
      expect(findTicket(sql, hash, limit)).toBeNull();
      expect(claimTicket(sql, hash, limit)).toBeNull();
    });
  });

  it("[reconnect-ticket-lifetime-claim-before] a link within the limits still works", async () => {
    await withOAuth(async (ctx) => {
      const { sql, createdAt, request } = await ready(ctx);
      const now = createdAt + 1000;
      const issued = await issueTicket(sql, ISSUER, request, now);
      expect(issued).not.toBeNull();
      const hash = await hashOf(issued?.url as string);
      expect(findTicket(sql, hash, now)?.hash).toBe(hash);
      expect(claimTicket(sql, hash, now)?.hash).toBe(hash);
    });
  });

  it("[reconnect-lifetime-sql-agrees] the SQL predicate agrees with endedBy and with the authorization point at every boundary", async () => {
    await withOAuth(async (ctx) => {
      const { sql, createdAt, request, grantId } = await ready(ctx);
      const principal = { grantId, profileId: "default" };
      const connection = { id: request.connectionId, generation: request.generation };
      const cases: Array<[number | null, number]> = [];
      for (const seen of [null, createdAt + 1000, createdAt + 40 * 24 * 60 * 60_000, createdAt + ABSOLUTE_MS - 5]) {
        const base = seen ?? createdAt;
        for (const now of [base + IDLE_MS - 1, base + IDLE_MS, createdAt + ABSOLUTE_MS - 1, createdAt + ABSOLUTE_MS, createdAt + ABSOLUTE_MS + 1]) {
          cases.push([seen, now]);
        }
      }
      for (const [seen, now] of cases) {
        sql.exec("UPDATE grant_meta SET last_seen_at = ? WHERE grant_id = ?", seen, grantId);
        const live = sql.exec(`SELECT 1 FROM grant_meta g WHERE g.grant_id = ?1 AND ${grantLiveSql("g", "?2")}`, grantId, now).toArray().length === 1;
        const expected = endedBy({ createdAt, lastSeenAt: seen }, now) === null;
        expect([seen, now, live]).toEqual([seen, now, expected]);
        expect([seen, now, stillAllowed(sql, principal, connection, now)]).toEqual([seen, now, expected]);
      }
    });
  });
});
