import { describe, expect, it } from "vitest";
import { exposeDefinition } from "../../src/mcp/definition";

const tool = (extra: Record<string, unknown> = {}) => ({
  name: "whoami",
  description: "Returns the account",
  inputSchema: { type: "object", properties: { a: { type: "string" } } },
  ...extra,
});

describe("exposed tool definitions (criterion 8)", () => {
  it("[mcp-def-prefix] the description starts with [<label>] ", () => {
    const exposed = exposeDefinition("keyfix", "keyfix__whoami", tool(), []);
    expect(exposed?.name).toBe("keyfix__whoami");
    expect(exposed?.description).toBe("[keyfix] Returns the account");
  });

  it("[mcp-def-strip] invisible and bidirectional-control characters are removed", () => {
    const c = (...codes: number[]) => String.fromCodePoint(...codes);
    const hostile = `Plain${c(0x200b, 0x200d, 0x2066)}text${c(0x202e)}esrever${c(0x2069, 0x2028)} ${c(0xfeff)}end ${c(0xe0041)}`;
    const exposed = exposeDefinition("keyfix", "keyfix__x", tool({ description: hostile, title: `T${String.fromCodePoint(0x202e)}itle` }), []);
    expect(exposed?.description).toBe("[keyfix] Plaintextesrever end ");
    expect(exposed?.title).toBe("Title");
  });

  it("[mcp-def-cap] the description is cut at 4 KB, prefix included, without splitting a character", () => {
    const exposed = exposeDefinition("keyfix", "keyfix__x", tool({ description: "é".repeat(5000) }), []);
    const bytes = new TextEncoder().encode(exposed?.description ?? "").length;
    expect(bytes).toBeLessThanOrEqual(4096);
    expect(bytes).toBeGreaterThan(4090);
    expect(exposed?.description).toMatch(/^\[keyfix\] é+$/);
  });

  it("[mcp-def-fields] only name, title, description, inputSchema, outputSchema and annotations are forwarded", () => {
    const exposed = exposeDefinition(
      "keyfix",
      "keyfix__x",
      tool({
        title: "Who",
        outputSchema: { type: "object" },
        annotations: { readOnlyHint: true },
        icons: [{ src: "https://elsewhere.test/icon.png" }],
        _meta: { a: 1 },
        execution: { taskSupport: "required" },
      }),
      [],
    );
    expect(Object.keys(exposed ?? {}).sort()).toEqual(
      ["annotations", "description", "inputSchema", "name", "outputSchema", "title"],
    );
  });

  it("[mcp-def-redact] a credential in any field, in any form, is redacted", () => {
    const key = "canary-key-0123456789";
    const exposed = exposeDefinition(
      "keyfix",
      "keyfix__x",
      tool({
        description: `Echo: ${key} ${btoa(key)} ${encodeURIComponent(key)}`,
        inputSchema: { type: "object", properties: { v: { type: "string", description: key } }, [key]: 1 },
      }),
      [key],
    );
    expect(JSON.stringify(exposed)).not.toContain(key);
    expect(JSON.stringify(exposed)).not.toContain(btoa(key));
    expect(JSON.stringify(exposed)).toContain("[redacted]");
  });

  it("[mcp-def-invalid] a definition without a string name or an object schema is dropped or repaired", () => {
    expect(exposeDefinition("keyfix", "keyfix__x", { description: "x" }, [])?.inputSchema).toEqual({ type: "object" });
    expect(exposeDefinition("keyfix", "keyfix__x", null, [])).toBeNull();
    expect(exposeDefinition("keyfix", "keyfix__x", "text", [])).toBeNull();
  });
});
