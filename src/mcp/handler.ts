/**
 * `/mcp` (001 plan step 7): both protocol eras on one URL, no protocol sessions. The OAuth library
 * has checked the token by now; this adds the checks of yugate's own grant record, then serves the
 * request with a fresh low-level `Server` (ADR-0011, plan Choices "Eras"). Per request: token,
 * grant record, catalog lookup in the profile, credential, authorization point, upstream, redaction.
 */
import { createMcpHandler, PROTOCOL_VERSION_META_KEY, Server } from "@modelcontextprotocol/server";
import { isOwnHostAndOrigin, parseIssuer } from "../admission";
import type { Env } from "../env";
import { log } from "../log/logger";
import { callTool, type RequestScope } from "./call";
import { initializeOf, recordCaps } from "./caps";
import { ensureCatalog, type CatalogDeps } from "./catalog";
import { bearerChallenge } from "./challenge";
import { profileConnections } from "./connections";
import type { ExposedTool } from "./definition";
import { admitGrant } from "./grant";
import { mapLimit } from "./limits";
import { noteToolOk } from "./seen";
import { MAX_FAN_OUT } from "./state";

const BEARER = /^bearer[\t ]+(\S+)$/i;

/** What the factory needs from the request: the deps and the scope, passed through `authInfo.extra`. */
interface Served {
  deps: CatalogDeps;
  scope: RequestScope;
}

const handler = createMcpHandler(
  (context) => {
    const served = context.authInfo?.extra?.served as Served | undefined;
    const server = new Server({ name: "yugate", version: "0.0.0" }, { capabilities: { tools: {} } });
    if (!served) return server;
    const { deps, scope } = served;
    scope.era = context.era;
    server.setRequestHandler("tools/list", async () => {
      const connections = profileConnections(deps.storage.sql, scope.profileId);
      const entries = await mapLimit(connections, MAX_FAN_OUT, (connection) => ensureCatalog(deps, connection));
      const tools: ExposedTool[] = entries.flatMap((entry) => entry?.tools ?? []);
      tools.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
      // Private to this harness's profile, and never cached by it: the next list sees profile changes.
      return (context.era === "modern" ? { tools, ttlMs: 0, cacheScope: "private" } : { tools }) as never;
    });
    server.setRequestHandler("tools/call", (request, ctx) => callTool(deps, scope, request.params as never, ctx as never) as never);
    return server;
  },
  { legacy: "stateless" },
);

/** Method names the metadata log may carry; anything else is `other`. */
const KNOWN = new Set(["initialize", "ping", "server/discover", "tools/list", "tools/call"]);

function describe(body: unknown, request: Request): { rpc?: string; protocol?: string } {
  const message = Array.isArray(body) ? body[0] : body;
  const record = (message ?? {}) as { method?: unknown; params?: { _meta?: Record<string, unknown>; protocolVersion?: unknown } };
  const rpc = typeof record.method === "string" ? (KNOWN.has(record.method) ? record.method : "other") : undefined;
  const candidates = [request.headers.get("MCP-Protocol-Version"), record.params?._meta?.[PROTOCOL_VERSION_META_KEY], record.params?.protocolVersion];
  const protocol = candidates.find((v): v is string => typeof v === "string" && /^\d{4}-\d{2}-\d{2}$/.test(v));
  return { rpc, protocol };
}

export const mcpHandler = {
  async fetch(request: Request, env: Env, ctx: ExecutionContext & { props?: unknown }): Promise<Response> {
    const owner = env.OWNER;
    const issuer = parseIssuer(env.YUGATE_ISSUER);
    if (!owner || !issuer) return new Response(null, { status: 500 });
    if (!isOwnHostAndOrigin(request, issuer)) return new Response(null, { status: 403 });
    if (request.method !== "POST") return new Response(null, { status: 405, headers: { Allow: "POST" } });
    const started = Date.now();
    const sql = owner.storage.sql;
    const bearer = BEARER.exec(request.headers.get("Authorization") ?? "")?.[1] ?? "";
    const grant = admitGrant(sql, bearer, ctx.props);
    if (!grant) {
      log("request", { method: "POST", route: "/mcp", status: 401, code: "grant_refused" });
      return bearerChallenge(issuer, true);
    }

    // Read once: the body is classified and the handshake recorded before the library's handler sees it.
    const text = await request.text();
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = undefined;
    }
    const declared = initializeOf(parsed);
    if (declared) recordCaps(sql, grant.grantId, declared);

    const scope: RequestScope = {
      ...grant,
      bearer,
      issuer,
      upstreamMs: { value: 0 },
      outcome: {},
    };
    const deps: CatalogDeps = { state: owner.mcp, storage: owner.storage, sql, keks: env };
    const served: Served = { deps, scope };
    const forwarded = new Request(request, { body: text });
    const response = await handler.fetch(forwarded, {
      authInfo: { token: "", clientId: grant.grantId, scopes: ["mcp"], extra: { served } },
      ...(parsed === undefined ? {} : { parsedBody: parsed }),
    });

    const { rpc, protocol } = describe(parsed, request);
    const finish = () => {
      if (scope.outcome.code === "ok") noteToolOk(sql, grant.grantId);
      log("mcp", {
        method: "POST",
        route: "/mcp",
        status: response.status,
        durationMs: Date.now() - started,
        grantId: grant.grantId,
        rpc,
        protocol: declared?.protocolVersion ?? protocol,
        connectionId: scope.outcome.connectionId,
        nameLength: scope.outcome.nameLength,
        code: scope.outcome.code,
      });
    };
    if (!(response.headers.get("Content-Type") ?? "").includes("application/json") || !response.body) {
      // A stream's headers go out before its work is done: it is logged when its body ends.
      if (!response.body) {
        finish();
        return response;
      }
      const done = new TransformStream<Uint8Array, Uint8Array>({ flush: finish });
      return new Response(response.body.pipeThrough(done), response);
    }
    // Server-Timing only on a JSON body, which is complete when it is sent.
    const total = Date.now() - started;
    finish();
    const timed = new Response(response.body, response);
    timed.headers.set("Server-Timing", `total;dur=${total}, upstream;dur=${scope.upstreamMs.value}`);
    return timed;
  },
};
