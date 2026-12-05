// Must stay first: silences library console output before any library loads.
import "./log/console";
// Second: replaces the global fetch before any library can use it (ADR-0005).
import "./egress/install";

import { isOwnHostAndOrigin, parseIssuer } from "./admission";
import { egressConfig } from "./egress/config";
import type { Env } from "./env";
import { serverError, withErrorBoundary } from "./log/boundary";
import { log } from "./log/logger";
import { MCP_TOKEN_SHAPE } from "./oauth/token-shape";
import { findRoute, type Route } from "./routes";

export { Gateway } from "./gateway";

const RETRY_AFTER_SECONDS = "60";

const refuse = (status: number, headers: HeadersInit = {}): Response => new Response(null, { status, headers });

function challenge(issuer: URL, presented: boolean): Response {
  const error = presented ? `, error="invalid_token"` : "";
  return refuse(401, {
    "WWW-Authenticate": `Bearer realm="OAuth", resource_metadata="${issuer.origin}/.well-known/oauth-protected-resource/mcp"${error}, scope="mcp"`,
    "Cache-Control": "no-store",
  });
}

function hasTokenShape(authorization: string | null): boolean {
  const token = authorization && /^bearer[\t ]+(\S+)$/i.exec(authorization)?.[1];
  return !!token && MCP_TOKEN_SHAPE.test(token);
}

/** The body, or null once it exceeds `max` bytes, whatever Content-Length claims. */
async function readCapped(request: Request, max: number): Promise<Uint8Array | null> {
  if (Number(request.headers.get("Content-Length") ?? 0) > max) return null;
  const chunks: Uint8Array[] = [];
  let size = 0;
  const reader = (request.body as ReadableStream<Uint8Array>).getReader();
  for (let next = await reader.read(); !next.done; next = await reader.read()) {
    size += next.value.byteLength;
    if (size > max) {
      await reader.cancel();
      return null;
    }
    chunks.push(next.value);
  }
  return new Uint8Array(await new Blob(chunks).arrayBuffer());
}

/** Everything the Worker can refuse is refused here, without waking the object (ADR-0010). */
async function admit(request: Request, env: Env, route: Route | undefined): Promise<Response> {
  const issuer = parseIssuer(env.YUGATE_ISSUER);
  if (!issuer) {
    log("error", { code: "issuer_not_configured", status: 500 });
    return serverError();
  }
  if (!egressConfig(env, issuer)) {
    log("error", { code: "egress_dev_config", status: 500 });
    return serverError();
  }
  if (!isOwnHostAndOrigin(request, issuer)) return refuse(403);
  if (!route) return refuse(404);
  if (!route.methods.includes(request.method)) return refuse(405, { Allow: route.methods.join(", ") });

  const limiter = route.rateLimit && env[route.rateLimit];
  if (limiter) {
    const ip = request.headers.get("CF-Connecting-IP") ?? "unknown";
    const { success } = await limiter.limit({ key: `${route.path}|${ip}` });
    if (!success) return refuse(429, { "Retry-After": RETRY_AFTER_SECONDS });
  }

  const authorization = request.headers.get("Authorization");
  if (route.bearer && !hasTokenShape(authorization)) return challenge(issuer, authorization !== null);

  let forwarded = request;
  if (request.body) {
    const body = await readCapped(request, route.maxBody);
    if (!body) return refuse(413);
    forwarded = new Request(request, { body });
  }
  return env.GATEWAY.get(env.GATEWAY.idFromName("owner")).fetch(forwarded);
}

export default {
  fetch(request: Request, env: Env): Promise<Response> {
    const route = findRoute(new URL(request.url).pathname);
    return withErrorBoundary(request, route?.path, () => admit(request, env, route));
  },
} satisfies ExportedHandler<Env>;
