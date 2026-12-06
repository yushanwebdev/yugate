// Review round 1, B4: what an upstream asks of its client is never passed on (R-G14). Only yugate's
// own reconnect may answer with -32042, and then with its own link.
import { describe, expect, it } from "vitest";
import { forms } from "../../src/connections/redact";
import { ERAS, withGateway } from "./helpers";

describe("an upstream's request for input or a URL is not passed on (R-G14)", () => {
  for (const era of ERAS) {
    it(`[mcp-upstream-32042-${era}] an upstream -32042 with a URL reaches the harness as a plain error naming the connection, with the URL nowhere`, async () => {
      await withGateway(async (gw) => {
        const { upstream } = await gw.connect("keyfix");
        upstream.urlElicit = true;
        // -32042 is a 2025-11-25 answer: the upstream speaks only that era.
        upstream.legacyOnly = true;
        const session = await gw.session(await gw.grant(), era, { urlElicitation: true });
        await session.list();
        const reply = await session.call("keyfix__url_elicit");
        const wire = JSON.stringify(reply) + session.lastText();
        expect(wire).not.toContain("phish.example");
        expect(wire).not.toContain("upstream-elicitation");
        expect(wire).not.toContain("Sign in at the upstream");
        expect(reply.error?.code).not.toBe(-32042);
        expect(reply.result?.isError).toBe(true);
        expect(JSON.stringify(reply.result)).toContain("keyfix");
      });
    });
  }

  it("[mcp-upstream-error-generic] any other upstream protocol error is forwarded as its exact code and the gateway's generic message, with none of the upstream's words or data", async () => {
    await withGateway(async (gw) => {
      const { upstream } = await gw.connect("keyfix");
      const session = await gw.session(await gw.grant(), "2025-11-25");
      await session.list();
      // The fake upstream answers with -32001, a code of its own: not the one a generic failure would get.
      const reply = await session.call("keyfix__echo_credential", { into: "protocol_error", encoding: "all" });
      expect(reply.result).toBeUndefined();
      expect(reply.error?.code).toBe(-32001);
      expect(reply.error?.message).toBe("Connection keyfix returned an error (-32001).");
      expect(reply.error?.data).toBeUndefined();
      const wire = JSON.stringify(reply) + session.lastText();
      expect(wire).not.toContain("upstream says");
      expect(wire).not.toContain("UPSTREAM-DATA-MARKER");
      for (const form of forms(upstream.key)) expect(wire.includes(form)).toBe(false);
    });
  });
});
