import { logError } from "./logger";

/** Top-level error boundary: a generic 500 to the client, the class and route to the log. */
export async function withErrorBoundary(
  request: Request,
  route: string | undefined,
  handle: () => Promise<Response>,
): Promise<Response> {
  try {
    return await handle();
  } catch (error) {
    logError(error, { method: request.method, route, status: 500 });
    return serverError();
  }
}

export const serverError = (): Response => Response.json({ error: "server_error" }, { status: 500 });
