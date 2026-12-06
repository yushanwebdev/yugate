// Review round 1, B2 and B3: the catalog is stored and served, so no credential may reach it, in a
// definition (also one echoing a refreshed token) or in a tool name (criterion 9).
import { describe, expect, it } from "vitest";
import { forms } from "../../src/connections/redact";
import { sink } from "../../src/log/logger";
import { PRE, rows, withOAuth, type Ctx } from "../connections/helpers";
import { withGateway } from "./helpers";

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
      const { upstream } = await gw.connect("keyfix");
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
        expect(lines.map((l) => JSON.parse(l) as Record<string, unknown>).some((l) => l.code === "tool_name_secret" && l.connection === "keyfix")).toBe(true);
      } finally {
        sink.write = original;
      }
    });
  });
});
