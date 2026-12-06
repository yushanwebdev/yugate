/**
 * The browser side of an upstream sign-in (001 plan step 8, ADR-0012): the ticket page and its passkey
 * check, the callback of each connection, and yugate's Client ID Metadata Document for a connection.
 */
import { parseIssuer } from "../admission";
import type { Env } from "../env";
import { KekMissing } from "../crypto/envelope";
import { log, logError } from "../log/logger";
import { isOwnPagePost } from "../passkeys/handlers";
import { cookie, sha256Hex } from "../passkeys/session";
import { findPasskey, recordUse } from "../passkeys/store";
import { authenticationOptions, verifyAssertion } from "../passkeys/webauthn";
import { invalidTicketPage, refusedPage, signedInPage, ticketPage } from "../pages/signin";
import signinScript from "../pages/signin.client.js";
import { secured } from "../pages/layout";
import { FLOW_COOKIE, FLOW_MS, finishFlow, startFlow, type FlowDeps } from "./flows";
import { oauthConnection } from "./oauth";
import { clientDocument } from "./register";
import { findTicket, ticketBinding } from "./tickets";

const CHALLENGE_MS = 5 * 60_000;
const PURPOSE = "upstream";
const TICKET = /^[A-Za-z0-9_-]{43}$/;
const CONNECTION_ID = /^[0-9a-f]{32}$/;

const json = (body: unknown, status = 200, headers: HeadersInit = {}) => {
  const all = new Headers(headers);
  all.set("Cache-Control", "no-store");
  return Response.json(body, { status, headers: all });
};
const refuse = (status: number, error: string) => json({ error }, status);

interface Context {
  request: Request;
  issuer: URL;
  storage: DurableObjectStorage;
  deps: FlowDeps;
}

function handler(handle: (context: Context) => Promise<Response>) {
  return async (request: Request, env: Env): Promise<Response> => {
    const issuer = parseIssuer(env.YUGATE_ISSUER);
    const owner = env.OWNER;
    if (!issuer || !owner) throw new Error("connection handler outside the object");
    return handle({ request, issuer, storage: owner.storage, deps: { storage: owner.storage, keks: env, state: owner.mcp } });
  };
}

/** A POST of yugate's own ticket page: same origin, a JSON body with a well-formed ticket. */
function ticketPost(handle: (context: Context, ticket: string, body: Record<string, unknown>) => Promise<Response>) {
  return handler(async (context) => {
    if (!isOwnPagePost(context.request, context.issuer)) return refuse(403, "forbidden_origin");
    const body: unknown = await context.request.json().catch(() => null);
    const input = typeof body === "object" && body !== null ? (body as Record<string, unknown>) : {};
    if (typeof input.ticket !== "string" || !TICKET.test(input.ticket)) return refuse(400, "invalid_ticket");
    return handle(context, input.ticket, input);
  });
}

const page = handler(async ({ request, storage }) => {
  const ticket = new URL(request.url).searchParams.get("ticket") ?? "";
  const found = TICKET.test(ticket) ? findTicket(storage.sql, await sha256Hex(ticket)) : null;
  const connection = found && oauthConnection(storage.sql, found.connectionId);
  return connection ? ticketPage({ ticket, label: connection.label, upstreamUrl: connection.url }) : invalidTicketPage();
});

const challenge = ticketPost(async ({ issuer, storage }, ticket) => {
  const hash = await sha256Hex(ticket);
  const found = findTicket(storage.sql, hash);
  if (!found) return refuse(400, "invalid_ticket");
  const options = await authenticationOptions(issuer);
  const now = Date.now();
  storage.sql.exec("DELETE FROM challenges WHERE expires_at <= ? OR (purpose = ? AND bound_cookie_hash = ?)", now, PURPOSE, hash);
  storage.sql.exec(
    "INSERT INTO challenges (id, purpose, challenge, binding_hash, bound_cookie_hash, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
    crypto.randomUUID(),
    PURPOSE,
    options.challenge,
    await ticketBinding(found),
    hash,
    now + CHALLENGE_MS,
  );
  return json(options);
});

const start = ticketPost(async ({ issuer, storage, deps }, ticket, body) => {
  const hash = await sha256Hex(ticket);
  const found = findTicket(storage.sql, hash);
  if (!found) return refuse(400, "invalid_ticket");
  // A challenge answers once, whether or not the answer is good.
  const [pending] = storage.sql
    .exec<{ challenge: string; binding_hash: string; expires_at: number }>(
      "DELETE FROM challenges WHERE purpose = ? AND bound_cookie_hash = ? RETURNING challenge, binding_hash, expires_at",
      PURPOSE,
      hash,
    )
    .toArray();
  if (!pending || pending.expires_at <= Date.now()) return refuse(400, "challenge_expired");
  if (pending.binding_hash !== (await ticketBinding(found))) return refuse(400, "verification_failed");
  const response = body.response as { id?: unknown } | undefined;
  const passkey = typeof response?.id === "string" ? findPasskey(storage.sql, response.id) : null;
  const use = passkey && (await verifyAssertion(issuer, pending.challenge, response, passkey));
  if (!passkey || !use) return refuse(400, "verification_failed");
  recordUse(storage.sql, passkey.id, use.counter, use.backedUp);
  let started;
  try {
    started = await startFlow(deps, hash);
  } catch (error) {
    if (error instanceof KekMissing) return refuse(503, "kek_missing");
    logError(error, { code: "signin_start_failed" });
    return refuse(400, "invalid_ticket");
  }
  if (!started) return refuse(400, "invalid_ticket");
  log("upstream", { code: "flow_started" });
  return json({ redirectTo: started.redirectTo }, 200, { "Set-Cookie": cookie(FLOW_COOKIE, started.cookie, "Lax", FLOW_MS / 1000) });
});

const callback = (prefix: string) =>
  handler(async ({ request, deps }) => {
    const id = new URL(request.url).pathname.slice(prefix.length);
    const clear = cookie(FLOW_COOKIE, "", "Lax", 0);
    const finished = CONNECTION_ID.test(id) ? await finishFlow(deps, request, id) : ({ ok: false, code: "bad_connection" } as const);
    const answer = finished.ok ? signedInPage(finished.label) : refusedPage();
    if (!finished.ok) log("upstream", { code: finished.code });
    // Only a finished flow clears the cookie: a refused request may be from a browser that is not the owner's.
    if (finished.ok) answer.headers.append("Set-Cookie", clear);
    return answer;
  });

const clientDoc = (prefix: string) =>
  handler(async ({ request, issuer, storage }) => {
    const name = new URL(request.url).pathname.slice(prefix.length);
    const id = /^([0-9a-f]{32})\.json$/.exec(name)?.[1];
    const connection = id ? oauthConnection(storage.sql, id) : null;
    if (!connection || connection.registration !== "cimd") return new Response(null, { status: 404 });
    return Response.json(clientDocument(issuer, connection.id, connection.label), { headers: { "Cache-Control": "public, max-age=300" } });
  });

export const CALLBACK_PREFIX = "/connections/callback/";
export const CLIENT_PREFIX = "/oauth/client/";

export const connectionHandlers = {
  "/connections/signin": page,
  "/connections/signin/challenge": challenge,
  "/connections/signin/start": start,
  "/assets/signin.js": async () => secured(signinScript, "text/javascript; charset=utf-8"),
};
export const connectionPrefixHandlers = {
  [CALLBACK_PREFIX]: callback(CALLBACK_PREFIX),
  [CLIENT_PREFIX]: clientDoc(CLIENT_PREFIX),
};
