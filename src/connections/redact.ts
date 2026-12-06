/**
 * Replaces a connection's credential, in each form criterion 9 names, in every string and key of
 * a value that came from upstream. A credential disguised some other way is not covered.
 */
const base64 = (text: string) => btoa(String.fromCharCode(...new TextEncoder().encode(text)));

/** The forms of a credential that criterion 9 names: exact, base64, base64url, URL-encoded, JSON-escaped. */
export function forms(secret: string): string[] {
  const padded = base64(secret);
  const bare = padded.replace(/=+$/, "");
  return [
    secret,
    padded,
    bare,
    bare.replaceAll("+", "-").replaceAll("/", "_"),
    encodeURIComponent(secret),
    JSON.stringify(secret).slice(1, -1),
  ];
}

export function redact<T>(value: T, secrets: string[]): T {
  // Longest first, so no shorter form leaves the tail of a longer one behind.
  const needles = [...new Set(secrets.filter(Boolean).flatMap(forms))].sort((a, b) => b.length - a.length);
  const clean = (text: string) => needles.reduce((out, needle) => out.replaceAll(needle, "[redacted]"), text);
  const walk = (node: unknown): unknown => {
    if (typeof node === "string") return clean(node);
    if (Array.isArray(node)) return node.map(walk);
    if (typeof node !== "object" || node === null) return node;
    return Object.fromEntries(Object.entries(node).map(([key, child]) => [clean(key), walk(child)]));
  };
  return walk(value) as T;
}
