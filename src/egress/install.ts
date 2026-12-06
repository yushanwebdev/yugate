/**
 * Side effect on import: `globalThis.fetch` becomes the guard's anonymous policy, so the libraries'
 * own fetches pass it too (ADR-0005). Import this before any library.
 */
import { env } from "cloudflare:workers";
import { parseIssuer } from "../admission";
import type { Env } from "../env";
import { egressConfig } from "./config";
import { EgressError } from "./error";
import { createGuard, type Destination } from "./guard";
import type { RequestClass } from "./limits";
import { cachedResolver, dohResolver, type Transport } from "./resolve";

const original = globalThis.fetch.bind(globalThis);
const transport: Transport = (request) => original(request);

let guard: ReturnType<typeof createGuard> | undefined;
function current() {
  if (guard) return guard;
  const settings = env as Env;
  const issuer = parseIssuer(settings.YUGATE_ISSUER);
  const config = issuer && egressConfig(settings, issuer);
  if (!issuer || !config) throw new EgressError("config");
  const resolver = cachedResolver(dohResolver(transport, { url: config.dohUrl }));
  return (guard = createGuard({ transport, resolver, ownHost: issuer.hostname, ...config }));
}

export const guardedFetch = (async (input: RequestInfo | URL, init?: RequestInit) =>
  current().fetch(input, init)) as typeof fetch;

/** Pass this to anything that sends a credential, e.g. the MCP client transport's `fetch`. */
export const credentialedFetch =
  (destination: Destination, kind: Exclude<RequestClass, "metadata">, beforeSend?: () => boolean) =>
  async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> =>
    current().credentialed(destination, kind, beforeSend)(input, init);

globalThis.fetch = guardedFetch;
