import { describe, expect, it } from "vitest";
import { sink } from "../../src/log/logger";
import { ERAS, withGateway, type Gw } from "./helpers";

const ENCODINGS = ["raw", "base64", "base64url", "url", "json", "all"];
const forms = (key: string) => [
  key,
  btoa(key),
  btoa(key).replace(/=+$/, ""),
  btoa(key).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
  encodeURIComponent(key),
  JSON.stringify(key).slice(1, -1),
];

async function one(gw: Gw) {
  const { upstream } = await gw.connect("keyfix");
  return upstream;
}

describe("a connection's credential never reaches a harness (criterion 9)", () => {
  for (const era of ["2026-07-28", "2025-11-25"] as const) {
    it(`[mcp-redact-${era}] the key is redacted from results, errors, structured content, progress and protocol errors in every form`, async () => {
      await withGateway(async (gw) => {
        const upstream = await one(gw);
        const harness = await gw.session(await gw.grant(), era);
        for (const into of ["result", "error", "structured", "progress", "protocol_error"]) {
          for (const encoding of ENCODINGS) {
            const seen: string[] = [];
            const reply = await harness.call("keyfix__echo_credential", { into, encoding }, {
              onprogress: (p) => seen.push(p.message ?? ""),
            });
            const wire = JSON.stringify(reply) + seen.join("|") + harness.lastText();
            for (const form of forms(upstream.key)) expect([into, encoding, wire.includes(form)]).toEqual([into, encoding, false]);
            // The result is still there, with the credential replaced.
            if (into === "protocol_error") expect(reply.error?.code).toBeDefined();
            else if (into === "progress") expect(seen.join("")).toContain("[redacted]");
            else expect(JSON.stringify(reply.result)).toContain("redacted");
          }
        }
      });
    });
  }

  it("[mcp-redact-definition] a key echoed in a tool definition, in any form, is redacted", async () => {
    await withGateway(async (gw) => {
      const upstream = await one(gw);
      upstream.echoInDescription = true;
      const harness = await gw.session(await gw.grant(), "2026-07-28");
      const { tools } = await harness.list();
      const described = tools.find((t) => t.name === "keyfix__described");
      expect(described?.description).toContain("[redacted]");
      for (const form of forms(upstream.key)) {
        expect(JSON.stringify(tools).includes(form)).toBe(false);
        expect(harness.lastText().includes(form)).toBe(false);
      }
    });
  });

  it("[mcp-resource-note] resource links and embedded resources become a text note; _meta is dropped", async () => {
    await withGateway(async (gw) => {
      await one(gw);
      const harness = await gw.session(await gw.grant(), "2026-07-28");
      const { result } = await harness.call("keyfix__resource_content");
      expect(result?.content).toEqual([
        { type: "text", text: "see the resources" },
        { type: "text", text: "[resource link not forwarded: https://elsewhere.test/linked]" },
        { type: "text", text: "[embedded resource not forwarded: file:///embedded]" },
      ]);
      // Whatever `_meta` the SDK adds for this era, the upstream's own is gone.
      expect(JSON.stringify(result?._meta ?? {})).not.toContain("keyfix/x");
    });
  });

  it("[mcp-upstream-input] an upstream's own request for input is not passed on: the call returns an error naming the connection", async () => {
    await withGateway(async (gw) => {
      await one(gw);
      for (const era of ERAS) {
        const harness = await gw.session(await gw.grant(), era);
        const { result, error } = await harness.call("keyfix__needs_input");
        expect(error).toBeUndefined();
        expect(result?.isError).toBe(true);
        expect(JSON.stringify(result)).toContain("keyfix");
        expect(JSON.stringify(result)).not.toContain("input_required");
      }
    });
  });
});

describe("the harness's own token stays at the gateway (criteria 9, 10)", () => {
  it("[mcp-bearer-args] a call whose arguments contain the token is refused, and nothing is sent or logged", async () => {
    await withGateway(async (gw) => {
      const upstream = await one(gw);
      const lines: string[] = [];
      const original = sink.write;
      sink.write = (line) => void lines.push(line);
      try {
        const harness = await gw.grant();
        const secret = harness.token.split(":")[2] as string;
        const session = await gw.session(harness, "2025-11-25");
        await session.list();
        const calls = upstream.of("tools/call").length;
        for (const smuggled of [harness.token, secret, encodeURIComponent(harness.token), btoa(harness.token), `Bearer ${harness.token}`]) {
          for (const shape of [{ q: smuggled }, { nested: { deep: [smuggled] } }, { [smuggled]: 1 }]) {
            const { result, error } = await session.call("keyfix__whoami", shape);
            expect(error === undefined ? result?.isError : true).toBe(true);
            expect(JSON.stringify({ result, error })).not.toContain(secret);
          }
        }
        expect(upstream.of("tools/call").length).toBe(calls);
        expect(upstream.requests.every((r) => !JSON.stringify(r).includes(secret))).toBe(true);
        expect(lines.join("\n")).not.toContain(secret);
        expect(lines.join("\n")).toContain("bearer_in_arguments");
        // The call without it goes through.
        expect((await session.call("keyfix__whoami", { q: "fine" })).result?.isError).toBeUndefined();
      } finally {
        sink.write = original;
      }
    });
  });

  it("[mcp-log-metadata] the log holds metadata only: no token, key, argument, result or description", async () => {
    await withGateway(async (gw) => {
      const upstream = await one(gw);
      const lines: string[] = [];
      const original = sink.write;
      sink.write = (line) => void lines.push(line);
      try {
        const harness = await gw.grant();
        const session = await gw.session(harness, "2025-11-25");
        await session.list();
        await session.call("keyfix__echo_credential", { into: "result", encoding: "raw" });
        await session.call("keyfix__whoami", { marker: "argument-marker-77" });
        const log = lines.join("\n");
        for (const secret of [harness.token, harness.token.split(":")[2] as string, upstream.key, "argument-marker-77", "Returns the account"]) {
          expect(log).not.toContain(secret);
        }
        const mcp = lines.map((l) => JSON.parse(l) as Record<string, unknown>).filter((l) => l.event === "mcp");
        const call = mcp.find((l) => l.rpc === "tools/call" && l.nameLength === 14);
        expect(call).toMatchObject({ method: "POST", route: "/mcp", status: 200, protocol: "2025-11-25", nameLength: 14, code: "ok" });
        expect(mcp.some((l) => l.rpc === "initialize" && l.protocol === "2025-11-25")).toBe(true);
        expect(mcp.some((l) => l.rpc === "tools/list")).toBe(true);
      } finally {
        sink.write = original;
      }
    });
  });
});
