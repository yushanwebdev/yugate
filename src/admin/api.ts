/**
 * What every admin handler shares: a live admin session is required, and anything but a GET also
 * needs a passkey sign-in in the last 10 minutes (ADR-0002).
 */
import { parseIssuer } from "../admission";
import type { Env } from "../env";
import type { McpState } from "../mcp/state";
import { readAdminSession, STEP_UP_MS } from "./session";

export interface Context {
  env: Env;
  issuer: URL;
  storage: DurableObjectStorage;
  /** The in-memory state of `/mcp`: its egress paths, which tests replace. */
  mcp: McpState;
  method: string;
  input: Record<string, unknown>;
}

export const reply = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  Response.json(body, { status, headers: { "Cache-Control": "no-store", ...headers } });
export const refuse = (status: number, error: string, extra: Record<string, string> = {}) =>
  reply({ error, ...extra }, status, status === 401 ? { "WWW-Authenticate": "Bearer" } : {});

export function admin(handle: (context: Context) => Response | Promise<Response>) {
  return async (request: Request, env: Env): Promise<Response> => {
    const issuer = parseIssuer(env.YUGATE_ISSUER);
    const owner = env.OWNER;
    if (!issuer || !owner) throw new Error("admin handler outside the object");
    const session = await readAdminSession(owner.storage.sql, request);
    if (!session) return refuse(401, "invalid_session");
    const { method } = request;
    if (method !== "GET" && Date.now() - session.authAt >= STEP_UP_MS) return refuse(401, "step_up_required");
    const body: unknown = method === "GET" ? null : await request.json().catch(() => null);
    const input = typeof body === "object" && body !== null ? (body as Record<string, unknown>) : {};
    return handle({ env, issuer, storage: owner.storage, mcp: owner.mcp, method, input });
  };
}
