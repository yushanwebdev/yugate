/**
 * `/mcp` (001 plan step 7): both protocol eras on one URL, no protocol sessions. The OAuth library
 * has checked the token by now; this adds the checks of yugate's own grant record, then serves the
 * request with a fresh low-level `Server` (ADR-0011, plan Choices "Eras").
 */
import { createMcpHandler, Server } from "@modelcontextprotocol/server";
import { isOwnHostAndOrigin, parseIssuer } from "../admission";
import type { Env } from "../env";
import { bearerChallenge } from "./challenge";
import { admitGrant } from "./grant";

const BEARER = /^bearer[\t ]+(\S+)$/i;

interface Scope {
  grantId: string;
  profileId: string;
}

const handler = createMcpHandler(
  (context) => {
    const server = new Server({ name: "yugate", version: "0.0.0" }, { capabilities: { tools: {} } });
    const scope = context.authInfo?.extra?.scope as Scope | undefined;
    server.setRequestHandler("tools/list", () => ({ tools: scope ? [] : [] }));
    return server;
  },
  { legacy: "stateless" },
);

export const mcpHandler = {
  async fetch(request: Request, env: Env, ctx: ExecutionContext & { props?: unknown }): Promise<Response> {
    const owner = env.OWNER;
    const issuer = parseIssuer(env.YUGATE_ISSUER);
    if (!owner || !issuer) return new Response(null, { status: 500 });
    if (!isOwnHostAndOrigin(request, issuer)) return new Response(null, { status: 403 });
    if (request.method !== "POST") return new Response(null, { status: 405, headers: { Allow: "POST" } });
    const bearer = BEARER.exec(request.headers.get("Authorization") ?? "")?.[1] ?? "";
    const grant = admitGrant(owner.storage.sql, bearer, ctx.props);
    if (!grant) return bearerChallenge(issuer, true);
    const scope: Scope = grant;
    return handler.fetch(request, { authInfo: { token: "", clientId: grant.grantId, scopes: ["mcp"], extra: { scope } } });
  },
};
