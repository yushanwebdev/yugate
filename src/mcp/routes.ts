import type { Route } from "../routes";

// GET and DELETE get 405: no protocol sessions in either era.
export const mcpRoutes: Route[] = [{ path: "/mcp", methods: ["POST"], maxBody: 1024 * 1024, bearer: true }];
