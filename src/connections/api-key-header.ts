/**
 * The header an API key is sent in, for an upstream that does not take `Authorization: Bearer <key>`.
 * Token characters only, and never a header the gateway or the transport owns.
 */
const TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$/;
const OWNED = /^(?:host|cookie|set-cookie|origin|connection|upgrade|te|transfer-encoding|content-.*|mcp-.*|proxy-.*)$/i;

/** The name to store (null for the default `Authorization: Bearer`), or undefined when it is not allowed. */
export function parseApiKeyHeader(value: unknown): string | null | undefined {
  if (typeof value !== "string" || !TOKEN.test(value) || OWNED.test(value)) return undefined;
  return value.toLowerCase() === "authorization" ? null : value;
}
