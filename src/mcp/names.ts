/**
 * Exposed tool names (ADR-0007): `<label>__<tool>`, at most 48 characters from `A-Za-z0-9_-`.
 * A mapping once given is kept for as long as the upstream tool exists; only tools with no name
 * yet are given one, in the order of their upstream names, so the order an upstream lists them in
 * never changes the result.
 */
export const MAX_NAME = 48;
const HASH_LENGTHS = [6, 8, 10];

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

/**
 * Names for `upstream` tools of the connection `label`: the `existing` mapping (upstream name to
 * exposed name) for tools that are still listed, and new names for the rest, none equal to another.
 */
export async function assignNames(
  label: string,
  upstream: readonly string[],
  existing: ReadonlyMap<string, string>,
): Promise<Map<string, string>> {
  const listed = new Set(upstream);
  const names = new Map<string, string>();
  const taken = new Set<string>();
  // A name held by a tool that has gone stays reserved only while the tool is listed.
  for (const [name, exposed] of existing) {
    if (!listed.has(name)) continue;
    names.set(name, exposed);
    taken.add(exposed);
  }
  const prefix = `${label}__`;
  const sanitised = (name: string) => name.replace(/[^A-Za-z0-9_-]/g, "_");
  // A name that needs no change is placed first, so a sanitised twin of it is the one that is hashed.
  const fresh = [...listed].filter((n) => !names.has(n)).sort((a, b) => Number(sanitised(a) !== a) - Number(sanitised(b) !== b) || (a < b ? -1 : 1));
  for (const name of fresh) {
    const plain = prefix + sanitised(name);
    let chosen = plain.length <= MAX_NAME && !taken.has(plain) ? plain : undefined;
    if (chosen === undefined) {
      const hash = await sha256Hex(name);
      for (const length of HASH_LENGTHS) {
        const suffix = `_${hash.slice(0, length)}`;
        const candidate = plain.slice(0, MAX_NAME - suffix.length) + suffix;
        if (!taken.has(candidate)) {
          chosen = candidate;
          break;
        }
      }
    }
    if (chosen === undefined) throw new Error("no free name");
    names.set(name, chosen);
    taken.add(chosen);
  }
  return names;
}
