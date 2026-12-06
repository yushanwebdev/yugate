import { describe, expect, it } from "vitest";
import { assignNames } from "../../src/mcp/names";

const VALID = /^[A-Za-z0-9_-]{1,48}$/;
const sha = async (text: string) =>
  [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)))]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

describe("exposed tool names (ADR-0007)", () => {
  it("[mcp-name-basic] a name is <label>__<tool>", async () => {
    const names = await assignNames("keyfix", ["whoami", "slow"], new Map());
    expect(names.get("whoami")).toBe("keyfix__whoami");
    expect(names.get("slow")).toBe("keyfix__slow");
  });

  it("[mcp-name-chars] characters outside A-Za-z0-9_- become _, so . never survives", async () => {
    const names = await assignNames("gh", ["issues.create", "a b", "é"], new Map());
    expect(names.get("issues.create")).toBe("gh__issues_create");
    for (const name of names.values()) expect(name).toMatch(VALID);
  });

  it("[mcp-name-48] a name over 48 characters is cut and given a hash of the upstream name", async () => {
    const long = "x".repeat(80);
    const names = await assignNames("keyfix", [long], new Map());
    const name = names.get(long) as string;
    expect(name).toHaveLength(48);
    expect(name).toMatch(VALID);
    expect(name.endsWith(`_${(await sha(long)).slice(0, 6)}`)).toBe(true);
    const exact = "y".repeat(48 - "keyfix__".length);
    expect((await assignNames("keyfix", [exact], new Map())).get(exact)).toBe(`keyfix__${exact}`);
  });

  it("[mcp-name-collision] two tools that map to one name: the later one gets a hash, whatever the order", async () => {
    const one = await assignNames("gh", ["a.b", "a_b"], new Map());
    const other = await assignNames("gh", ["a_b", "a.b"], new Map());
    expect([...one.entries()].sort()).toEqual([...other.entries()].sort());
    expect(new Set(one.values()).size).toBe(2);
    expect(one.get("a_b")).toBe("gh__a_b");
    expect(one.get("a.b")).toBe(`gh__a_b_${(await sha("a.b")).slice(0, 6)}`);
  });

  it("[mcp-name-8hex] a six-character hash that is taken is lengthened to 8, then 10", async () => {
    const hash = await sha("a.b");
    const taken = new Map([
      ["other1", `gh__a_b_${hash.slice(0, 6)}`],
      ["other2", "gh__a_b"],
    ]);
    const listed = ["a.b", "other1", "other2"];
    const eight = await assignNames("gh", listed, taken);
    expect(eight.get("a.b")).toBe(`gh__a_b_${hash.slice(0, 8)}`);
    taken.set("other3", `gh__a_b_${hash.slice(0, 8)}`);
    expect((await assignNames("gh", [...listed, "other3"], taken)).get("a.b")).toBe(`gh__a_b_${hash.slice(0, 10)}`);
  });

  it("[mcp-name-sticky] a stored name stays with its tool: reordering and new tools never remap it", async () => {
    const first = await assignNames("gh", ["a_b", "a.b"], new Map());
    const stored = new Map(first);
    const again = await assignNames("gh", ["a.b", "a_b", "a-b", "z"], stored);
    expect(again.get("a_b")).toBe(first.get("a_b"));
    expect(again.get("a.b")).toBe(first.get("a.b"));
    expect(new Set(again.values()).size).toBe(4);
    // A tool that returns after a pause is given a name no existing tool holds.
    const reversed = await assignNames("gh", ["z", "a-b", "a.b", "a_b"], new Map(again));
    expect([...reversed.entries()].sort()).toEqual([...again.entries()].sort());
  });
});
