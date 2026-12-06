/**
 * The path and method allowlist, shared by the Worker's edge checks and the logger.
 * Each area exports its own routes; add one line here per area.
 */
import { adminRoutes } from "./admin/routes";
import { connectionRoutes } from "./connections/routes";
import { cliLoginRoutes } from "./cli-login/routes";
import { authorizeRoutes } from "./authorize/routes";
import { mcpRoutes } from "./mcp/routes";
import { oauthRoutes } from "./oauth/routes";
import { passkeyRoutes } from "./passkeys/routes";

export interface Route {
  /** Exact pathname, or the leading part of one when `prefix` is set (an id follows it). */
  path: string;
  prefix?: true;
  methods: readonly string[];
  /** Largest request body, in bytes. */
  maxBody: number;
  /** `/mcp` only: a bearer token of the library's shape is required at the edge. */
  bearer?: boolean;
  /** Rate Limiting binding applied per client IP. */
  rateLimit?: "RL_ANON" | "RL_TOKEN";
}

export const ROUTES: readonly Route[] = [
  ...mcpRoutes,
  ...oauthRoutes,
  ...passkeyRoutes,
  ...adminRoutes,
  ...cliLoginRoutes,
  ...authorizeRoutes,
  ...connectionRoutes,
];

export const findRoute = (pathname: string): Route | undefined =>
  ROUTES.find((r) => r.path === pathname) ??
  ROUTES.find((r) => r.prefix && pathname.startsWith(r.path) && pathname.length > r.path.length && !pathname.slice(r.path.length).includes("/"));
