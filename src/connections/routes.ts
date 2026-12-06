import type { Route } from "../routes";

const maxBody = 16 * 1024;
// Anonymous requests that read a ticket or a flow, or write a challenge, are limited per IP at the edge.
const anonymous = { maxBody, rateLimit: "RL_ANON" } as const;

export const connectionRoutes: Route[] = [
  { path: "/connections/signin", methods: ["GET"], ...anonymous },
  { path: "/connections/signin/challenge", methods: ["POST"], ...anonymous },
  { path: "/connections/signin/start", methods: ["POST"], ...anonymous },
  // One callback and one client document per connection: the id is the rest of the path.
  { path: "/connections/callback/", prefix: true, methods: ["GET"], ...anonymous },
  { path: "/oauth/client/", prefix: true, methods: ["GET"], ...anonymous },
  { path: "/assets/signin.js", methods: ["GET"], maxBody },
];
