import type { Route } from "../routes";

// `/authorize` itself is listed with the OAuth routes. OAuth and page endpoints take 16 KB.
const maxBody = 16 * 1024;
const post = { methods: ["POST"], maxBody, rateLimit: "RL_ANON" } as const;

export const authorizeRoutes: Route[] = [
  { path: "/authorize/challenge", ...post },
  { path: "/authorize/approve", ...post },
  { path: "/assets/consent.js", methods: ["GET"], maxBody },
];
