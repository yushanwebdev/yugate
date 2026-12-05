import type { Route } from "../routes";

const maxBody = 16 * 1024;
// All anonymous: they write a challenge or spend a code, so they are limited per IP at the edge.
const post = { methods: ["POST"], maxBody, rateLimit: "RL_ANON" } as const;

export const cliLoginRoutes: Route[] = [
  { path: "/cli/login", methods: ["GET"], maxBody, rateLimit: "RL_ANON" },
  { path: "/cli/login/options", ...post },
  { path: "/cli/login/verify", ...post },
  { path: "/cli/token", ...post },
  { path: "/assets/cli-login.js", methods: ["GET"], maxBody },
];
