/** Setup, passkey sign-in and add-passkey (001 plan step 3, criterion 2). */
import { parseIssuer } from "../admission";
import type { Env } from "../env";
import { assetHandlers } from "../pages/assets";
import { loginPage, passkeysPage, setupPage, setupUnavailable } from "../pages/passkeys";
import {
  cookie,
  createSession,
  endSession,
  PREAUTH_COOKIE,
  randomToken,
  readCookie,
  readSession,
  SESSION_COOKIE,
  sha256Hex,
} from "./session";
import {
  completeSetup,
  findPasskey,
  insertPasskey,
  listPasskeys,
  putChallenge,
  recordUse,
  setupClosed,
  takeChallenge,
  type Purpose,
} from "./store";
import { authenticationOptions, registrationOptions, verifyAssertion, verifyRegistration } from "./webauthn";

/** Adding a passkey needs a sign-in this recent. */
const FRESH_MS = 5 * 60_000;

interface Context {
  request: Request;
  env: Env;
  issuer: URL;
  storage: DurableObjectStorage;
  owner: NonNullable<Env["OWNER"]>;
}

const json = (body: unknown, status = 200, headers: HeadersInit = {}) => {
  const all = new Headers(headers);
  all.set("Cache-Control", "no-store");
  return Response.json(body, { status, headers: all });
};
const refuse = (status: number, error: string, headers: HeadersInit = {}) => json({ error }, status, headers);

/** A browser POST from a yugate page: the issuer's `Origin`, and same-origin when the browser says. */
export function isOwnPagePost(request: Request, issuer: URL): boolean {
  const site = request.headers.get("Sec-Fetch-Site");
  return request.headers.get("Origin") === issuer.origin && (site === null || site === "same-origin");
}

function handler(handle: (context: Context) => Response | Promise<Response>) {
  return async (request: Request, env: Env): Promise<Response> => {
    const issuer = parseIssuer(env.YUGATE_ISSUER);
    const owner = env.OWNER;
    if (!issuer || !owner) throw new Error("page handler outside the object");
    // Every browser POST must come from a yugate page.
    if (request.method === "POST" && !isOwnPagePost(request, issuer)) return refuse(403, "forbidden_origin");
    return handle({ request, env, issuer, owner, storage: owner.storage });
  };
}

async function body(request: Request): Promise<Record<string, unknown>> {
  const value: unknown = await request.json().catch(() => null);
  return typeof value === "object" && value !== null ? (value as Record<string, unknown>) : {};
}

/** Options for a browser with no session, with the pre-auth cookie its challenge is bound to. */
async function anonymousChallenge(storage: DurableObjectStorage, purpose: Purpose, options: { challenge: string }) {
  const token = randomToken();
  putChallenge(storage.sql, purpose, options.challenge, await sha256Hex(token));
  return json(options, 200, { "Set-Cookie": cookie(PREAUTH_COOKIE, token, "Strict", 300) });
}

async function anonymousAnswer(request: Request, storage: DurableObjectStorage, purpose: Purpose) {
  const token = readCookie(request, PREAUTH_COOKIE);
  return token ? takeChallenge(storage.sql, purpose, await sha256Hex(token)) : null;
}

/** 410 for good once set up; 503 while there is no secret to set up with. */
function setupState({ env, storage }: Context): 410 | 503 | null {
  if (setupClosed(storage.sql)) return 410;
  return env.YUGATE_SETUP_SECRET ? null : 503;
}
const setupRefusal = (status: 410 | 503) => refuse(status, status === 410 ? "setup_closed" : "setup_unavailable");

async function isSecret(given: unknown, secret: string): Promise<boolean> {
  if (typeof given !== "string") return false;
  // Hashing first gives timingSafeEqual two inputs of one length.
  const [a, b] = await Promise.all(
    [given, secret].map((v) => crypto.subtle.digest("SHA-256", new TextEncoder().encode(v))),
  );
  return crypto.subtle.timingSafeEqual(a as ArrayBuffer, b as ArrayBuffer);
}

const setup = handler((context) => {
  const state = setupState(context);
  return state ? setupUnavailable(state) : setupPage();
});

const setupOptions = handler(async (context) => {
  const state = setupState(context);
  if (state) return setupRefusal(state);
  const { request, env, owner, storage, issuer } = context;
  const wait = owner.setupLimiter.take(request.headers.get("CF-Connecting-IP") ?? "unknown");
  if (wait) return refuse(429, "too_many_tries", { "Retry-After": String(wait) });
  const { secret } = await body(request);
  if (!(await isSecret(secret, env.YUGATE_SETUP_SECRET as string))) return refuse(403, "wrong_secret");
  return anonymousChallenge(storage, "setup", await registrationOptions(issuer, []));
});

const setupVerify = handler(async (context) => {
  const { request, storage, issuer } = context;
  const response = await body(request);
  const state = setupState(context);
  if (state) return setupRefusal(state);
  const challenge = await anonymousAnswer(request, storage, "setup");
  if (!challenge) return refuse(400, "challenge_expired");
  const passkey = await verifyRegistration(issuer, challenge, response);
  if (!passkey) return refuse(400, "verification_failed");
  // Checked again inside the transaction: another completion may have run during verification.
  if (!completeSetup(storage, passkey)) return setupRefusal(410);
  return json({ ok: true }, 200, { "Set-Cookie": cookie(PREAUTH_COOKIE, "", "Strict", 0) });
});

const login = handler(() => loginPage());

const loginOptions = handler(async ({ storage, issuer }) =>
  anonymousChallenge(storage, "signin", await authenticationOptions(issuer)),
);

const loginVerify = handler(async ({ request, storage, issuer }) => {
  const response = await body(request);
  const challenge = await anonymousAnswer(request, storage, "signin");
  if (!challenge) return refuse(400, "challenge_expired");
  const passkey = typeof response.id === "string" ? findPasskey(storage.sql, response.id) : null;
  const use = passkey && (await verifyAssertion(issuer, challenge, response, passkey));
  if (!passkey || !use) return refuse(400, "verification_failed");
  recordUse(storage.sql, passkey.id, use.counter, use.backedUp);
  await endSession(storage.sql, request);
  const headers = new Headers();
  headers.append("Set-Cookie", cookie(SESSION_COOKIE, await createSession(storage.sql), "Lax"));
  headers.append("Set-Cookie", cookie(PREAUTH_COOKIE, "", "Strict", 0));
  return json({ ok: true }, 200, headers);
});

const passkeys = handler(async ({ request, storage }) => {
  if (!(await readSession(storage.sql, request))) {
    return new Response(null, { status: 303, headers: { Location: "/login", "Cache-Control": "no-store" } });
  }
  return passkeysPage(listPasskeys(storage.sql).map((p) => p.label));
});

/** The session of an owner who signed in less than 5 minutes ago, or the refusal to send. */
async function freshSession({ request, storage }: Context) {
  const session = await readSession(storage.sql, request);
  if (!session) return refuse(401, "sign_in_required");
  return Date.now() - session.authAt < FRESH_MS ? session : refuse(403, "recent_sign_in_required");
}

const addOptions = handler(async (context) => {
  const session = await freshSession(context);
  if (session instanceof Response) return session;
  const { storage, issuer } = context;
  const options = await registrationOptions(issuer, listPasskeys(storage.sql));
  // Bound to the session rather than to a pre-auth cookie: only it can answer.
  putChallenge(storage.sql, "add", options.challenge, session.tokenHash);
  return json(options);
});

const addVerify = handler(async (context) => {
  const { request, storage, issuer } = context;
  const response = await body(request);
  const session = await freshSession(context);
  if (session instanceof Response) return session;
  const challenge = takeChallenge(storage.sql, "add", session.tokenHash);
  if (!challenge) return refuse(400, "challenge_expired");
  const passkey = await verifyRegistration(issuer, challenge, response);
  if (!passkey || findPasskey(storage.sql, passkey.id)) return refuse(400, "verification_failed");
  insertPasskey(storage.sql, passkey);
  return json({ ok: true });
});

export const passkeyHandlers = {
  "/setup": setup,
  "/setup/options": setupOptions,
  "/setup/verify": setupVerify,
  "/login": login,
  "/login/options": loginOptions,
  "/login/verify": loginVerify,
  "/passkeys": passkeys,
  "/passkeys/options": addOptions,
  "/passkeys/verify": addVerify,
  ...assetHandlers,
};
