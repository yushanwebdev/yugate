import type { Route } from "../routes";

// OAuth and page endpoints take at most 16 KB (ADR-0010).
const maxBody = 16 * 1024;
const metadata = { methods: ["GET", "HEAD"], maxBody };

export const oauthRoutes: Route[] = [
  { path: "/.well-known/oauth-authorization-server", ...metadata },
  { path: "/.well-known/oauth-protected-resource/mcp", ...metadata },
  { path: "/authorize", methods: ["GET"], maxBody, rateLimit: "RL_ANON" },
  { path: "/register", methods: ["POST"], maxBody, rateLimit: "RL_ANON" },
  { path: "/token", methods: ["POST"], maxBody, rateLimit: "RL_TOKEN" },
];
