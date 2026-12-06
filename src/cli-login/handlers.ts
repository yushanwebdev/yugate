/** `yugate login`: the passkey page, and the exchange of its one-time code (001 plan step 5). */
import { parseIssuer } from "../admission";
import type { Env } from "../env";
import { secured } from "../pages/layout";
import { isOwnPagePost } from "../passkeys/handlers";
import {
  cookie,
  createSession,
  endSession,
  PREAUTH_COOKIE,
  randomToken,
  readCookie,
  SESSION_COOKIE,
  sha256Hex,
} from "../passkeys/session";
import { findPasskey, putChallenge, recordUse, takeChallenge } from "../passkeys/store";
import { authenticationOptions, verifyAssertion } from "../passkeys/webauthn";
import script from "./page.client.js";
import { callbackUrl, parseLoginParams, type LoginParams } from "./params";
import { issueCode, redeemCode } from "./store";

// The address of this page and of the redirect carry the code and state: never sent as a referrer.
const NO_REFERRER = { "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" };

const json = (body: unknown, status = 200, headers: Headers = new Headers()) => {
  for (const [name, value] of Object.entries(NO_REFERRER)) headers.set(name, value);
  return Response.json(body, { status, headers });
};
const refuse = (status: number, error: string) => json({ error }, status);

function page(main: string, status: number): Response {
  const response = secured(
    `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Command-line sign-in · yugate</title>
<main>
<h1>Command-line sign-in</h1>
${main}
</main>
<script src="/assets/webauthn.js"></script>
<script src="/assets/cli-login.js"></script>
</html>`,
    "text/html; charset=utf-8",
    status,
  );
  response.headers.set("Referrer-Policy", "no-referrer");
  return response;
}

function context(env: Env) {
  const issuer = parseIssuer(env.YUGATE_ISSUER);
  if (!issuer || !env.OWNER) throw new Error("page handler outside the object");
  return { issuer, storage: env.OWNER.storage };
}

async function login(request: Request): Promise<Response> {
  const query = new URL(request.url).searchParams;
  // A repeated parameter is as good as a missing one.
  const params = parseLoginParams((name) => (query.getAll(name).length === 1 ? query.get(name) : null));
  if (!params) {
    return page(`<p>This sign-in link is not valid. Run <code>yugate login</code> again.</p>`, 400);
  }
  // Every value shown is a checked number.
  return page(
    `<p>The <code>yugate</code> command line waiting on <strong>127.0.0.1:${params.port}</strong> asks to
administer this gateway.</p>
<p>Continue only if you just ran <code>yugate login</code> on this computer and it names the same port.</p>
<button id="cli" type="button">Sign in with a passkey</button>
<p id="status" role="status"></p>`,
    200,
  );
}

const body = async (request: Request): Promise<Record<string, unknown>> => {
  const value: unknown = await request.json().catch(() => null);
  return typeof value === "object" && value !== null ? (value as Record<string, unknown>) : {};
};

/** Binds the passkey challenge to this browser and to exactly this port, PKCE challenge and state. */
const binding = (preauth: string, params: LoginParams) =>
  sha256Hex([preauth, params.port, params.codeChallenge, params.state].join("\n"));

async function options(request: Request, env: Env): Promise<Response> {
  const { issuer, storage } = context(env);
  if (!isOwnPagePost(request, issuer)) return refuse(403, "forbidden_origin");
  const input = await body(request);
  const params = parseLoginParams((name) => input[name]);
  if (!params) return refuse(400, "invalid_request");
  const preauth = randomToken();
  const assertion = await authenticationOptions(issuer);
  putChallenge(storage.sql, "cli", assertion.challenge, await binding(preauth, params));
  return json(assertion, 200, new Headers({ "Set-Cookie": cookie(PREAUTH_COOKIE, preauth, "Strict", 300) }));
}

/** A fresh passkey assertion gives a browser session and a one-time code for the loopback callback. */
async function verify(request: Request, env: Env): Promise<Response> {
  const { issuer, storage } = context(env);
  if (!isOwnPagePost(request, issuer)) return refuse(403, "forbidden_origin");
  const input = await body(request);
  const params = parseLoginParams((name) => input[name]);
  if (!params) return refuse(400, "invalid_request");
  const preauth = readCookie(request, PREAUTH_COOKIE);
  const challenge = preauth ? takeChallenge(storage.sql, "cli", await binding(preauth, params)) : null;
  if (!challenge) return refuse(400, "challenge_expired");
  const assertion = (input.credential ?? {}) as { id?: unknown };
  const passkey = typeof assertion.id === "string" ? findPasskey(storage.sql, assertion.id) : null;
  const use = passkey && (await verifyAssertion(issuer, challenge, assertion, passkey));
  if (!passkey || !use) return refuse(400, "verification_failed");
  recordUse(storage.sql, passkey.id, use.counter, use.backedUp);

  await endSession(storage.sql, request);
  const browser = await createSession(storage.sql);
  const code = await issueCode(storage.sql, { ...params, browserSessionHash: await sha256Hex(browser) });
  const redirect = callbackUrl(params.port);
  redirect.searchParams.set("code", code);
  redirect.searchParams.set("state", params.state);
  const headers = new Headers();
  headers.append("Set-Cookie", cookie(SESSION_COOKIE, browser, "Lax"));
  headers.append("Set-Cookie", cookie(PREAUTH_COOKIE, "", "Strict", 0));
  return json({ redirectTo: redirect.href }, 200, headers);
}

/** Called by the command line, not a browser: the code and its verifier are the only proof. */
async function token(request: Request, env: Env): Promise<Response> {
  const { storage } = context(env);
  const input = await body(request);
  const session = typeof input.code === "string" ? await redeemCode(storage, input.code, input.code_verifier) : null;
  return session ? json({ session }) : refuse(400, "invalid_grant");
}

export const cliLoginHandlers = {
  "/cli/login": login,
  "/cli/login/options": options,
  "/cli/login/verify": verify,
  "/cli/token": token,
  "/assets/cli-login.js": async () => secured(script, "text/javascript; charset=utf-8"),
};
