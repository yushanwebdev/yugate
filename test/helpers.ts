import { env } from "cloudflare:workers";
import { runInDurableObject } from "cloudflare:test";
import type { Gateway } from "../src/gateway";

export const ISSUER = "https://gate.test";

export function inGateway<T>(
  name: string,
  fn: (instance: Gateway, state: DurableObjectState) => T | Promise<T>,
): Promise<T> {
  return runInDurableObject(env.GATEWAY.get(env.GATEWAY.idFromName(name)), fn);
}

/** A token with the library's shape that was never issued. */
export const UNKNOWN_TOKEN = `owner:${"g".repeat(16)}:${"s".repeat(32)}`;
