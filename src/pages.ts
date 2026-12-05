import type { Env } from "./env";

/**
 * Every route the OAuth library does not serve itself. Each area (passkeys, consent, CLI login,
 * upstream sign-in, reconnect, admin API) exports its handlers by path; add one line per area.
 */
type Handler = (request: Request, env: Env, ctx: ExecutionContext) => Promise<Response>;

const handlers: Record<string, Handler> = {};

export const pagesHandler = {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const handler = handlers[new URL(request.url).pathname];
    return handler ? handler(request, env, ctx) : new Response(null, { status: 404 });
  },
};
