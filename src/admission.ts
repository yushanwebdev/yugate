/**
 * Checks made by the Worker and again by the object; change them together (ADR-0010).
 */

/** The configured issuer, if it is a bare https origin (or http on loopback, for local runs). */
export function parseIssuer(value: string | undefined): URL | null {
  if (!value) return null;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.origin !== value) return null;
  const loopback = url.hostname === "127.0.0.1" || url.hostname === "localhost" || url.hostname === "[::1]";
  return url.protocol === "https:" || (url.protocol === "http:" && loopback) ? url : null;
}

/** False for a Host that is not the gateway's own, or an Origin that is present and not its own. */
export function isOwnHostAndOrigin(request: Request, issuer: URL): boolean {
  const defaultPort = issuer.protocol === "https:" ? "443" : "80";
  const isOwnHost = (host: string) =>
    host === issuer.host || (issuer.port === "" && host === `${issuer.hostname}:${defaultPort}`);
  const header = request.headers.get("Host");
  if (header !== null && !isOwnHost(header.toLowerCase())) return false;
  if (!isOwnHost(new URL(request.url).host)) return false;
  const origin = request.headers.get("Origin");
  return origin === null || origin === issuer.origin;
}
