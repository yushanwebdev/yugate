/** Local-run settings of the guard, refused unless the issuer is a loopback URL (ADR-0005). */
import { DOH_URL } from "./resolve";

export interface EgressConfig {
  dohUrl: string;
  devOrigins: ReadonlyMap<string, string>;
}

const isLoopback = (url: URL) => ["127.0.0.1", "localhost", "[::1]"].includes(url.hostname);
const loopbackHttp = (value: unknown): value is string =>
  typeof value === "string" && URL.canParse(value) && new URL(value).protocol === "http:" && isLoopback(new URL(value));

function parseOrigins(json: string): Map<string, string> | null {
  let value: unknown;
  try {
    value = JSON.parse(json);
  } catch {
    return null;
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const origins = new Map<string, string>();
  for (const [from, to] of Object.entries(value)) {
    if (!URL.canParse(from) || !loopbackHttp(to) || new URL(to).origin !== to) return null;
    const url = new URL(from);
    if (url.origin !== from || url.protocol !== "https:" || url.port || !url.hostname.endsWith(".test")) return null;
    origins.set(from, to);
  }
  return origins;
}

/** Null when a local-run setting is malformed, or set while the issuer is not loopback. */
export function egressConfig(
  env: { YUGATE_DEV_ORIGINS?: string; YUGATE_DEV_DOH_URL?: string },
  issuer: URL,
): EgressConfig | null {
  const { YUGATE_DEV_ORIGINS: origins, YUGATE_DEV_DOH_URL: dohUrl } = env;
  if (!origins && !dohUrl) return { dohUrl: DOH_URL, devOrigins: new Map() };
  if (!isLoopback(issuer)) return null;
  if (dohUrl && !loopbackHttp(dohUrl)) return null;
  const devOrigins = origins ? parseOrigins(origins) : new Map<string, string>();
  return devOrigins && { dohUrl: dohUrl || DOH_URL, devOrigins };
}
