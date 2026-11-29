// Every admin call goes through here (C41): same-origin, JSON bodies only,
// and a custom header the Worker requires, so a cross-site form or a simple
// CORS request can never reach the admin API. Cloudflare Access adds the
// Cf-Access-Jwt-Assertion header at the edge; the Worker validates it (C20).

const ADMIN_HEADER = "X-Yugate-Admin";

export class AdminApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
  ) {
    super(`admin API ${status}: ${code}`);
  }
}

export async function adminFetch<T>(
  path: `/api/admin/${string}`,
  init: { method?: "GET" | "POST" | "DELETE"; body?: unknown } = {},
): Promise<T> {
  const res = await fetch(path, {
    method: init.method ?? "GET",
    credentials: "same-origin",
    mode: "same-origin",
    redirect: "error",
    headers: {
      [ADMIN_HEADER]: "1",
      ...(init.body !== undefined ? { "Content-Type": "application/json" } : {}),
    },
    body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
  });
  const data = (await res.json().catch(() => ({}))) as { error?: string };
  if (!res.ok) throw new AdminApiError(res.status, data.error ?? "unknown");
  return data as T;
}
