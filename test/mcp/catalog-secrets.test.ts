// Review round 1, B2 and B3: the catalog is stored and served, so no credential may reach it, in a
// definition (also one echoing a refreshed token) or in a tool name (criterion 9).
import { describe, expect, it } from "vitest";
import { forms } from "../../src/connections/redact";
import { sink } from "../../src/log/logger";
import { PRE, rows, withOAuth, type Ctx } from "../connections/helpers";
import { withGateway } from "./helpers";
import { FakeUpstream } from "./upstream";

const WORK = "work";
const tableText = () => JSON.stringify(rows("SELECT * FROM tool_catalog"));

async function connectOAuth(ctx: Ctx, label: string) {
  ctx.oauth.preRegister(PRE.id, PRE.secret, "https://gate.test/connections/callback");
  const added = await ctx.add(label, { oauthClientId: PRE.id, clientSecret: PRE.secret });
  expect(added.status, JSON.stringify(added.body)).toBe(201);
  expect((await ctx.signIn(label, WORK)).status).toBe(200);
}

describe("the catalog never holds a credential (criterion 9)", () => {
  it("[mcp-catalog-refreshed-token] a token echoed by the retried tools/list after a 401 and a refresh is in neither the response nor the stored catalog", async () => {
    await withOAuth(async (ctx) => {
      await connectOAuth(ctx, "oauthfix-work");
      const session = await ctx.gw.session(await ctx.gw.grant(), "2025-11-25");
      await session.list();
      const old = ctx.oauth.accessTokenOf(WORK);
      ctx.oauth.mcp.echoBearer = true;
      ctx.oauth.end("expired", (r) => r.type === "access_token");
      const listed = await session.list();
      expect(ctx.oauth.refreshes).toBe(1);
      const fresh = ctx.oauth.accessTokenOf(WORK);
      expect(fresh).not.toBe(old);
      // The retried request was the one that echoed the new token.
      expect(ctx.oauth.mcp.of("tools/list").at(-1)?.authorization).toBe(`Bearer ${fresh}`);
      const wire = JSON.stringify(listed.tools) + session.lastText();
      const stored = tableText();
      for (const token of [old, fresh]) {
        for (const form of forms(token)) {
          expect(wire.includes(form)).toBe(false);
          expect(stored.includes(form)).toBe(false);
        }
      }
      expect(listed.tools.find((t) => t.name === "oauthfix-work__described")?.description).toContain("[redacted]");
    });
  });

  it("[mcp-catalog-name-secret] a tool whose name holds the credential, in any form, is left out of the list, the catalog table and the log", async () => {
    await withGateway(async (gw) => {
      const { id: connectionId, upstream } = await gw.connect("keyfix");
      upstream.extraTools = [...forms(upstream.key), "innocent"];
      const lines: string[] = [];
      const original = sink.write;
      sink.write = (line) => void lines.push(line);
      try {
        const session = await gw.session(await gw.grant(), "2025-11-25");
        const { tools } = await session.list();
        const names = tools.map((t) => t.name);
        expect(names).toContain("keyfix__innocent");
        expect(names).toContain("keyfix__whoami");
        const wire = JSON.stringify(tools) + session.lastText();
        const stored = JSON.stringify(gw.rows("SELECT * FROM tool_catalog"));
        const log = lines.join("\n");
        for (const form of forms(upstream.key)) {
          expect(wire.includes(form)).toBe(false);
          expect(stored.includes(form)).toBe(false);
          expect(log.includes(form)).toBe(false);
        }
        // The rest of the connection's tools are unaffected, and the omission is logged as metadata.
        expect(tools.filter((t) => t.name.startsWith("keyfix__")).length).toBe(7);
        expect(lines.map((l) => JSON.parse(l) as Record<string, unknown>).some((l) => l.code === "tool_name_secret" && l.connectionId === connectionId)).toBe(true);
      } finally {
        sink.write = original;
      }
    });
  });
  it("[mcp-catalog-stale-resanitised] a stale catalog row that holds the credential, in a definition or a name, is served without it when the upstream fails", async () => {
    await withGateway(async (gw) => {
      const { id, upstream } = await gw.connect("keyfix");
      const session = await gw.session(await gw.grant(), "2025-11-25");
      const good = (await session.list()).tools.map((t) => t.name);
      const sql = gw.owner.state.storage.sql;
      // Rows as an older build, or a credential that changed form, could have left them.
      const [row] = gw.rows<{ definition_json: string }>("SELECT definition_json FROM tool_catalog WHERE exposed_name = 'keyfix__whoami'");
      const definition = JSON.parse(row?.definition_json ?? "{}") as Record<string, unknown>;
      definition.description = `leaks ${forms(upstream.key).join(" ")}`;
      definition.inputSchema = { type: "object", properties: { [upstream.key]: { type: "string", description: upstream.key } } };
      sql.exec("UPDATE tool_catalog SET definition_json = ? WHERE exposed_name = 'keyfix__whoami'", JSON.stringify(definition));
      const named = { ...definition, name: `keyfix__${upstream.key}` };
      sql.exec(
        "INSERT INTO tool_catalog (connection_id, upstream_name, exposed_name, definition_json, definition_sha256, fetched_at) VALUES (?, ?, ?, ?, 'x', ?)",
        id, "named", `keyfix__${upstream.key}`, JSON.stringify(named), Date.now(),
      );
      // Acquisition fails, so the stale path cannot lean on the credential the fetch would have read.
      const mcp = gw.owner.instance.mcp;
      mcp.credentials = { acquire: () => Promise.reject(new Error("down")) };
      mcp.catalogs.clear();
      mcp.clients.clear();
      const listed = await session.list();
      const wire = JSON.stringify(listed.tools) + session.lastText();
      for (const form of forms(upstream.key)) expect(wire.includes(form)).toBe(false);
      expect(listed.tools.map((t) => t.name)).toEqual(good);
      expect(listed.tools.find((t) => t.name === "keyfix__whoami")?.description).toContain("[redacted]");
    });
  });

  it("[mcp-catalog-stale-no-kek] when the credentials cannot be opened there is nothing to redact with: the upstream failing, nothing stale is served", async () => {
    await withGateway(async (gw) => {
      const { upstream } = await gw.connect("keyfix");
      const session = await gw.session(await gw.grant(), "2025-11-25");
      const good = (await session.list()).tools.map((t) => t.name);
      expect(good).toContain("keyfix__whoami");
      const mcp = gw.owner.instance.mcp;
      const holder = gw.owner.instance as unknown as { env: Record<string, unknown> };
      const env = holder.env;
      const drop = () => {
        mcp.catalogs.clear();
        mcp.clients.clear();
      };
      upstream.failList = 500;
      // Control: with the key-encryption key, the stored catalog is served (redacted) while the upstream is down.
      drop();
      expect((await session.list()).tools.map((t) => t.name)).toEqual(good);
      // The key is gone: the stored rows cannot be redacted, so none is served.
      holder.env = { ...env, YUGATE_KEK_K1: undefined };
      try {
        drop();
        expect((await session.list()).tools.map((t) => t.name).filter((n) => n.startsWith("keyfix__"))).toEqual([]);
      } finally {
        holder.env = env;
      }
    });
  });

  it("[mcp-catalog-label-secret] a connection whose label is its credential is in no log line", async () => {
    await withGateway(async (gw) => {
      const key = "label-is-key-01";
      const { upstream } = await gw.connect(key, { upstream: new FakeUpstream(key) });
      upstream.extraTools = [key];
      const lines: string[] = [];
      const original = sink.write;
      sink.write = (line) => void lines.push(line);
      try {
        const session = await gw.session(await gw.grant(), "2025-11-25");
        await session.list();
        await session.call(`${key}__whoami`);
        const log = lines.join("\n");
        expect(log).toContain("tool_name_secret");
        for (const form of forms(key)) expect(log.includes(form)).toBe(false);
      } finally {
        sink.write = original;
      }
    });
  });
});
