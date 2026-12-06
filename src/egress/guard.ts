/**
 * The one way out (ADR-0005). `fetch` is the anonymous policy and replaces the global one;
 * `credentialed` is the only way to send a credential or anything but a GET.
 */
import { isPublicAddress } from "./address";
import { EgressError } from "./error";
import { startExchange } from "./exchange";
import { createBudget, LIMITS, type Budget, type Limit, type RequestClass } from "./limits";
import { DOH_URL, type Resolver, type Transport } from "./resolve";
import { checkName, checkUrl, normaliseName } from "./url";

export interface GuardOptions {
  /** The original fetch. */
  transport: Transport;
  resolver: Resolver;
  /** The gateway's own host name, never a destination. */
  ownHost: string;
  dohUrl?: string;
  /** Local runs only: `https://*.test` origin to the loopback origin that serves it. */
  devOrigins?: ReadonlyMap<string, string>;
  limits?: Record<RequestClass, Limit>;
  budget?: Budget;
}

/** Where a credential may go: a connection's recorded origin, or its validated token endpoint. */
export type Destination = { origin: string } | { url: string };

const CREDENTIAL_HEADERS = ["Authorization", "Cookie", "Proxy-Authorization"];
/** All an anonymous request keeps: anything else could be a credential under another name. */
const ANONYMOUS_HEADERS = ["Accept", "Accept-Language", "Cache-Control", "MCP-Protocol-Version", "User-Agent"];
const FOLLOWED = new Set([301, 302, 303, 307, 308]);
const MAX_REDIRECTS = 3;

const callerSignal = (input: RequestInfo | URL, init?: RequestInit): AbortSignal | undefined =>
  init?.signal ?? (input instanceof Request ? input.signal : undefined);
const discard = (response: Response) => void response.body?.cancel().catch(() => {});

export function createGuard(options: GuardOptions) {
  const { transport, resolver, ownHost, dohUrl = DOH_URL, devOrigins, limits = LIMITS } = options;
  const budget = options.budget ?? createBudget();

  /** Checks one hop and returns where to send it. Nothing is sent to a refused target. */
  async function admit(url: URL): Promise<URL> {
    const checked = checkUrl(url, ownHost);
    const name = checked.hostname;
    const answer = await resolver(name).catch(() => {
      throw new EgressError("dns_failed");
    });
    for (const alias of answer.names) checkName(normaliseName(alias), ownHost);
    if (answer.addresses.length === 0) throw new EgressError("dns_failed");
    for (const address of answer.addresses) {
      const isPublic = isPublicAddress(address);
      if (isPublic === null) throw new EgressError("dns_failed");
      if (!isPublic) throw new EgressError("private_address");
    }
    const mapped = devOrigins?.get(checked.origin);
    if (!mapped) return checked;
    // Only the path and query move over: resolving them as a reference could change the authority.
    const target = new URL(mapped);
    target.pathname = checked.pathname;
    target.search = checked.search;
    if (target.origin !== mapped) throw new EgressError("destination");
    return target;
  }

  async function anonymous(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
    const request = new Request(input, init);
    if (request.method !== "GET") throw new EgressError("method");
    if (CREDENTIAL_HEADERS.some((h) => request.headers.has(h))) throw new EgressError("credential_header");
    const kept = new Headers();
    for (const name of ANONYMOUS_HEADERS) {
      const value = request.headers.get(name);
      if (value !== null) kept.set(name, value);
    }
    const exchange = startExchange(limits.metadata, callerSignal(input, init));
    const get = (target: URL | string) =>
      exchange.bounded(
        transport(new Request(target, { headers: new Headers(kept), redirect: "manual", signal: exchange.signal })),
      );
    try {
      let url = new URL(request.url);
      // The resolver's own URL: `node:dns` reaches it through the global fetch.
      if (url.origin + url.pathname === dohUrl) return exchange.capped(await get(url), budget);
      for (let redirects = 0; ; redirects++) {
        const response = await get(await exchange.bounded(admit(url)));
        if (!FOLLOWED.has(response.status) || request.redirect !== "follow") return exchange.capped(response, budget);
        discard(response);
        if (redirects === MAX_REDIRECTS) throw new EgressError("too_many_redirects");
        const location = response.headers.get("Location");
        if (!location || !URL.canParse(location, url)) throw new EgressError("bad_redirect");
        url = new URL(location, url);
      }
    } catch (error) {
      exchange.abort(error);
      throw error;
    }
  }

  /**
   * `beforeSend` is the caller's authorization point: it runs synchronously at the last moment, after
   * the name check, the address check and the body are ready, and a false answer sends nothing.
   */
  function credentialed(destination: Destination, kind: Exclude<RequestClass, "metadata">, beforeSend?: () => boolean) {
    return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const request = new Request(input, init);
      const url = new URL(request.url);
      const allowed =
        "url" in destination ? url.href === new URL(destination.url).href : url.origin === new URL(destination.origin).origin;
      if (!allowed) throw new EgressError("destination");
      const headers = new Headers(request.headers);
      headers.delete("Host");
      const exchange = startExchange(limits[kind], callerSignal(input, init));
      try {
        const target = await exchange.bounded(admit(url));
        const body = request.body ? await exchange.bounded(request.arrayBuffer()) : null;
        const outgoing = new Request(target, { method: request.method, headers, body, redirect: "manual", signal: exchange.signal });
        // No await between this check and the hand-over to the transport.
        if (beforeSend && !beforeSend()) throw new EgressError("not_allowed");
        const response = await exchange.bounded(transport(outgoing));
        if (response.status >= 300 && response.status < 400) {
          discard(response);
          throw new EgressError("redirect");
        }
        return exchange.capped(response, budget);
      } catch (error) {
        exchange.abort(error);
        throw error;
      }
    };
  }

  return { fetch: anonymous as typeof fetch, credentialed };
}
