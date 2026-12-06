import { createAdminSession } from "../../src/admin/session";
import type { Env } from "../../src/env";
import type { Gateway } from "../../src/gateway";
import { ISSUER, inGateway } from "../helpers";

export const KEK = btoa("k".repeat(32));
export const MINUTE = 60_000;

/** A fresh object with the key-encryption key set, unless `vars` says otherwise. */
export function fresh<T>(
  fn: (admin: Awaited<ReturnType<typeof client>>, instance: Gateway, state: DurableObjectState) => Promise<T>,
  vars: Partial<Env> = {},
) {
  return inGateway(crypto.randomUUID(), async (instance, state) => {
    const holder = instance as unknown as { env: Env };
    holder.env = { ...holder.env, YUGATE_KEK_K1: KEK, ...vars } as Env;
    return fn(await client(instance, state), instance, state);
  });
}

/** Calls the admin API with a live admin session; `as` replaces the bearer token. */
async function client(instance: Gateway, state: DurableObjectState) {
  const session = await createAdminSession(state.storage.sql);
  return async (path: string, body?: unknown, as: string | null = session) => {
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (as !== null) headers.Authorization = `Bearer ${as}`;
    const response = await instance.fetch(
      new Request(ISSUER + path, {
        method: body === undefined ? "GET" : "POST",
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
      }),
    );
    const json = (await response.json().catch(() => ({}))) as Record<string, unknown>;
    return { status: response.status, body: json, headers: response.headers };
  };
}

export const keyed = (label: string, extra: Record<string, unknown> = {}) => ({
  label,
  url: "https://up.example.com/mcp",
  auth: "api_key",
  apiKey: `canary-${label}`,
  ...extra,
});
