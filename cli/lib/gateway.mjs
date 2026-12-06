// The one way the command line talks to a gateway.
/* global fetch, URL, AbortSignal */
import { CliError } from "./error.mjs";

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** The gateway's origin: https, or http only on this computer. */
export function gatewayOrigin(value) {
  const url = URL.canParse(value) ? new URL(value) : null;
  const secure = url && (url.protocol === "https:" || (url.protocol === "http:" && LOOPBACK.has(url.hostname)));
  if (!secure || url.username || url.password || url.pathname !== "/" || url.search || url.hash) {
    throw new CliError("The gateway URL must be like https://gate.example.com (http only on localhost).");
  }
  return url.origin;
}

/** A redirect is an error: a code or a session is never sent anywhere but the gateway named. */
export async function send(origin, path, { body, headers = {} } = {}) {
  let response;
  try {
    response = await fetch(origin + path, {
      method: body === undefined ? "GET" : "POST",
      headers: body === undefined ? headers : { ...headers, "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      redirect: "error",
      signal: AbortSignal.timeout(30_000),
    });
  } catch {
    throw new CliError(`No answer from ${origin}.`);
  }
  return { status: response.status, body: await response.json().catch(() => ({})) };
}
