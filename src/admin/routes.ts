import type { Route } from "../routes";

// Exact paths: names travel in the body. Admin session only; see src/admin/handlers.ts.
const maxBody = 16 * 1024;

export const adminRoutes: Route[] = [
  { path: "/admin/profiles", methods: ["GET", "POST"], maxBody },
  { path: "/admin/profiles/add", methods: ["POST"], maxBody },
  { path: "/admin/profiles/remove", methods: ["POST"], maxBody },
  { path: "/admin/connections", methods: ["GET", "POST"], maxBody },
  { path: "/admin/connections/preview", methods: ["POST"], maxBody },
  { path: "/admin/connections/signin", methods: ["POST"], maxBody },
  { path: "/admin/connections/tools", methods: ["POST"], maxBody },
  { path: "/admin/connections/confirm", methods: ["POST"], maxBody },
  { path: "/admin/grants", methods: ["GET"], maxBody },
  { path: "/admin/grants/revoke", methods: ["POST"], maxBody },
];
