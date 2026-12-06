import { describe, expect, it } from "vitest";
import { markRevoked } from "../../src/grants/revoke";
import { age, DAY } from "../token/helpers";
import { ISSUER } from "../helpers";
import { withGateway, type Gw } from "./helpers";

describe("/mcp checks the grant, not only the token (criteria 5, 10)", () => {
  it("[mcp-token-ok] a token the library accepts reaches the gateway core", async () => {
    await withGateway(async (gw) => {
      await gw.connect("keyfix");
      const harness = await gw.grant();
      const reply = await harness.rpc("ping");
      expect(reply.status).toBe(200);
      expect(reply.final?.result).toEqual({});
    });
  });

  it("[mcp-revoked-marker] a grant whose marker is set is refused though the library still holds its tokens", async () => {
    await withGateway(async (gw) => {
      const harness = await gw.grant();
      expect((await harness.rpc("ping")).status).toBe(200);
      // The library's cleanup failed part-way: the tokens are still there, the marker is not.
      expect(markRevoked(gw.owner.state.storage.sql, harness.grantId, "owner")).toBe(true);
      expect(gw.rows("SELECT 1 FROM oauth_kv WHERE k LIKE ?", `token:owner:${harness.grantId}:%`).length).toBeGreaterThan(0);
      const reply = await harness.rpc("ping");
      expect(reply.status).toBe(401);
      expect(reply.headers.get("WWW-Authenticate")).toMatch(/^Bearer .*resource_metadata=.*error="invalid_token"/);
    });
  });

  it("[mcp-grant-age] a grant 90 days after approval is refused though its access token is valid", async () => {
    await withGateway(async (gw) => {
      const harness = await gw.grant();
      age(gw.owner, harness.grantId, { created: 90 * DAY + 1000 });
      expect((await harness.rpc("ping")).status).toBe(401);
    });
  });

  it("[mcp-grant-binding] a grant whose reference or profile differs from the token's props is refused", async () => {
    await withGateway(async (gw) => {
      await gw.connect("keyfix");
      const ref = await gw.grant();
      gw.owner.state.storage.sql.exec("UPDATE grant_meta SET grant_ref = 'other' WHERE grant_id = ?", ref.grantId);
      expect((await ref.rpc("ping")).status).toBe(401);
      const profile = await gw.grant("work");
      gw.owner.state.storage.sql.exec("UPDATE grant_meta SET profile_id = 'default' WHERE grant_id = ?", profile.grantId);
      expect((await profile.rpc("ping")).status).toBe(401);
    });
  });

  it("[mcp-grant-unknown] a token whose grant has no record is refused", async () => {
    await withGateway(async (gw) => {
      const harness = await gw.grant();
      gw.owner.state.storage.sql.exec("DELETE FROM grant_meta WHERE grant_id = ?", harness.grantId);
      expect((await harness.rpc("ping")).status).toBe(401);
    });
  });

  /** The stored record of the grant's access token, as the library keeps it. */
  const storedToken = (gw: Gw, grantId: string) => {
    const [row] = gw.rows<{ k: string; v: string }>("SELECT k, v FROM oauth_kv WHERE k LIKE ?", `token:owner:${grantId}:%`);
    return { key: (row as { k: string }).k, record: JSON.parse((row as { v: string }).v) as Record<string, unknown> };
  };
  const rewrite = (gw: Gw, key: string, record: Record<string, unknown>) =>
    gw.owner.state.storage.sql.exec("UPDATE oauth_kv SET v = ? WHERE k = ?", JSON.stringify(record), key);

  it("[mcp-token-audience] an access token issued for another resource is refused with a 401 challenge", async () => {
    await withGateway(async (gw) => {
      const harness = await gw.grant();
      expect((await harness.rpc("ping")).status).toBe(200);
      const { key, record } = storedToken(gw, harness.grantId);
      expect(record.audience).toBe(`${ISSUER}/mcp`);
      rewrite(gw, key, { ...record, audience: "https://other.test/mcp" });
      const reply = await harness.rpc("ping");
      expect(reply.status).toBe(401);
      expect(reply.headers.get("WWW-Authenticate")).toMatch(/error="invalid_token"/);
      // The grant itself is untouched: only this token's audience is wrong.
      expect(gw.rows("SELECT revoked_at FROM grant_meta WHERE grant_id = ?", harness.grantId)).toEqual([{ revoked_at: null }]);
    });
  });

  it("[mcp-token-expired] an expired access token is refused with a 401 challenge, its grant still live", async () => {
    await withGateway(async (gw) => {
      const harness = await gw.grant();
      expect((await harness.rpc("ping")).status).toBe(200);
      const { key, record } = storedToken(gw, harness.grantId);
      rewrite(gw, key, { ...record, expiresAt: Math.floor(Date.now() / 1000) - 60 });
      const reply = await harness.rpc("ping");
      expect(reply.status).toBe(401);
      expect(reply.headers.get("WWW-Authenticate")).toMatch(/error="invalid_token"/);
      expect(gw.rows("SELECT revoked_at FROM grant_meta WHERE grant_id = ?", harness.grantId)).toEqual([{ revoked_at: null }]);
    });
  });

  it("[mcp-tool-ok-recorded] a tool call the upstream answers marks the grant at most once a minute, a refused one never", async () => {
    await withGateway(async (gw) => {
      await gw.connect("keyfix");
      const grant = await gw.grant();
      const harness = await gw.session(grant, "2026-07-28");
      const mark = () => gw.rows<{ at: number | null }>("SELECT last_tool_ok_at AS at FROM grant_meta WHERE grant_id = ?", grant.grantId)[0]?.at;
      expect(mark()).toBeNull();
      expect((await harness.call("keyfix__nothing")).error).toBeDefined();
      expect(mark()).toBeNull();
      expect((await harness.call("keyfix__whoami")).result).toBeDefined();
      const first = mark();
      expect(first).toBeTypeOf("number");
      expect((await harness.call("keyfix__whoami")).result).toBeDefined();
      expect(mark()).toBe(first);
      gw.owner.state.storage.sql.exec("UPDATE grant_meta SET last_tool_ok_at = ? WHERE grant_id = ?", Date.now() - 61_000, grant.grantId);
      expect((await harness.call("keyfix__whoami")).result).toBeDefined();
      expect(mark()).toBeGreaterThan(Date.now() - 5_000);
    });
  });
});
