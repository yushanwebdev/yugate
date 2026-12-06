import type { Route } from "../routes";

// OAuth and page endpoints take at most 16 KB (ADR-0010).
const maxBody = 16 * 1024;
const page = { methods: ["GET"], maxBody };
// Anonymous POSTs that read a secret or write a challenge row are limited per IP at the edge.
const anonymous = { methods: ["POST"], maxBody, rateLimit: "RL_ANON" } as const;

export const passkeyRoutes: Route[] = [
  { path: "/setup", ...page, rateLimit: "RL_ANON" },
  { path: "/setup/options", ...anonymous },
  { path: "/setup/verify", ...anonymous },
  { path: "/login", ...page },
  { path: "/login/options", ...anonymous },
  { path: "/login/verify", ...anonymous },
  { path: "/passkeys", ...page },
  { path: "/passkeys/options", methods: ["POST"], maxBody },
  { path: "/passkeys/verify", methods: ["POST"], maxBody },
  { path: "/assets/webauthn.js", ...page },
  { path: "/assets/passkeys.js", ...page },
];
