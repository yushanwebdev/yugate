import { adminHandlers } from "./admin/handlers";
import { connectionHandlers, connectionPrefixHandlers } from "./connections/handlers";
import { cliLoginHandlers } from "./cli-login/handlers";
import { authorizeHandlers } from "./authorize/handlers";
import type { Env } from "./env";
import { passkeyHandlers } from "./passkeys/handlers";

/**
 * Every route the OAuth library does not serve itself. Each area (passkeys, consent, CLI login,
 * upstream sign-in, reconnect, admin API) exports its handlers by path; add one line per area.
 */
type Handler = (request: Request, env: Env, ctx: ExecutionContext) => Promise<Response>;

const handlers: Record<string, Handler> = {
  ...passkeyHandlers,
  ...adminHandlers,
  ...cliLoginHandlers,
  ...authorizeHandlers,
  ...connectionHandlers,
};
/** Routes with an id after the path (`src/routes.ts`, `prefix`): the longest listed prefix. */
const prefixHandlers: Record<string, Handler> = { ...connectionPrefixHandlers };

export const pagesHandler = {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const { pathname } = new URL(request.url);
    const prefix = Object.keys(prefixHandlers).find((p) => pathname.startsWith(p) && pathname.length > p.length);
    const handler = Object.hasOwn(handlers, pathname) ? handlers[pathname] : prefix === undefined ? undefined : prefixHandlers[prefix];
    return handler ? handler(request, env, ctx) : new Response(null, { status: 404 });
  },
};
