// Follow-up of Plan step 5: an API-key upstream that wants its key in a header other than `Authorization: Bearer`.
import { describe, expect, it } from "vitest";
import { connectionById } from "../../src/mcp/connections";
import { storedCredentials } from "../../src/mcp/credentials";
import { fresh, keyed, KEK } from "../admin/helpers";
import { withGateway } from "../mcp/helpers";

const idOf = (sql: SqlStorage, label: string) => sql.exec<{ id: string }>("SELECT id FROM connections WHERE label = ?", label).one().id;
const acquire = async (state: DurableObjectState, label: string) => {
  const connection = connectionById(state.storage.sql, idOf(state.storage.sql, label));
  if (!connection) throw new Error("no connection");
  return storedCredentials.acquire({ sql: state.storage.sql, keks: { YUGATE_KEK_K1: KEK } }, connection);
};

describe("--api-key-header", () => {
  it("[apikey-header-stored] the header name is saved next to the connection, listed, and the key is sent bare in it", async () => {
    await fresh(async (admin, _instance, state) => {
      expect((await admin("/admin/connections", keyed("custom", { apiKeyHeader: "X-Api-Key" }))).status).toBe(201);
      expect((await admin("/admin/connections", keyed("plain"))).status).toBe(201);
      expect((await admin("/admin/connections", keyed("explicit", { apiKeyHeader: "authorization" }))).status).toBe(201);
      const listed = Object.fromEntries(((await admin("/admin/connections")).body.connections as Record<string, unknown>[]).map((c) => [c.label, c]));
      expect(listed.custom).toMatchObject({ apiKeyHeader: "X-Api-Key" });
      expect(listed.plain).not.toHaveProperty("apiKeyHeader");
      expect(listed.explicit).not.toHaveProperty("apiKeyHeader");
      expect(JSON.stringify(listed)).not.toContain("canary");
      expect((await acquire(state, "custom")).headers).toEqual({ "X-Api-Key": "canary-custom" });
      expect((await acquire(state, "plain")).headers).toEqual({ Authorization: "Bearer canary-plain" });
      expect((await acquire(state, "explicit")).headers).toEqual({ Authorization: "Bearer canary-explicit" });
      expect((await acquire(state, "custom")).secrets).toEqual(["canary-custom"]);
    });
  });

  it("[apikey-header-refused] a header that is not a plain name, or that the gateway owns, is refused and nothing is saved", async () => {
    await fresh(async (admin, _instance, state) => {
      for (const header of [
        "Host", "host", "Cookie", "Set-Cookie", "Content-Type", "content-length", "Mcp-Name", "MCP-Protocol-Version", "Mcp-Param-X",
        "Proxy-Authorization", "Transfer-Encoding", "Connection", "Origin", "Bad Header", "a:b", "x\r\ny", "", "ü", "x".repeat(65), 5, null,
      ]) {
        const response = await admin("/admin/connections", keyed("up", { apiKeyHeader: header }));
        expect([header, response.status, response.body.error]).toEqual([header, 400, "invalid_api_key_header"]);
        expect((await admin("/admin/connections/preview", keyed("up", { apiKeyHeader: header }))).body.error).toBe("invalid_api_key_header");
      }
      const open = await admin("/admin/connections", { label: "open", url: "https://up.example.com/mcp", auth: "none", apiKeyHeader: "X-Api-Key" });
      expect([open.status, open.body.error]).toEqual([400, "invalid_api_key_header"]);
      expect(state.storage.sql.exec("SELECT * FROM connections").toArray()).toEqual([]);
    });
  });

  it("[apikey-header-call] a call carries the key in that header only, and it is redacted from what comes back", async () => {
    await withGateway(async (gw) => {
      const upstream = new (await import("../mcp/upstream")).FakeUpstream("canary-header-key");
      upstream.accepts = () => true;
      await gw.connect("custom", { upstream, apiKeyHeader: "X-Api-Key" });
      const sent: Headers[] = [];
      const prior = gw.owner.instance.mcp.transport;
      gw.owner.instance.mcp.transport = (destination, kind) => (input, init) => {
        sent.push(new Headers(init?.headers));
        return prior(destination, kind)(input, init);
      };
      const harness = await gw.session(await gw.grant(), "2026-07-28");
      expect((await harness.call("custom__whoami")).result?.structuredContent).toEqual({ account: "keyfix" });
      const echoed = await harness.call("custom__echo_credential", { into: "result", encoding: "all" });
      expect(JSON.stringify(echoed) + harness.lastText()).not.toContain("canary-header-key");
      expect(sent.length).toBeGreaterThan(0);
      for (const headers of sent) {
        expect(headers.get("X-Api-Key")).toBe("canary-header-key");
        expect(headers.get("Authorization")).toBeNull();
      }
    });
  });
});
