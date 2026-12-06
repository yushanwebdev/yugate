/**
 * `/authorize`, the consent page and its completion (001 plan step 4, ADR-0003, ADR-0009).
 *
 * Without an owner browser session nothing is looked up, so no anonymous request makes yugate fetch
 * a Client ID Metadata Document. Nothing in the request names or preselects a profile.
 */
import {
  AuthorizationError,
  CimdFetchError,
  type OAuthHelpers,
} from "@cloudflare/workers-oauth-provider";
import { parseIssuer } from "../admission";
import { SqliteKV } from "../db/oauth-kv";
import type { Env } from "../env";
import { logError } from "../log/logger";
import { OWNER_ID } from "../oauth/token-shape";
import { SCOPE } from "../oauth/scope";
import { consentPage, errorPage, signInPage } from "../pages/consent";
import { isOwnPagePost } from "../passkeys/handlers";
import consentScript from "../pages/consent.client.js";
import { secured } from "../pages/layout";
import { randomToken, readSession, sha256Hex } from "../passkeys/session";
import { findPasskey, recordUse } from "../passkeys/store";
import { authenticationOptions, verifyAssertion } from "../passkeys/webauthn";
import {
  bindingHash,
  deleteConsent,
  findConsent,
  putConsentChallenge,
  saveConsent,
  takeConsentChallenge,
  type Choice,
  type PendingConsent,
} from "./consents";
import { cleanUpRevoked } from "../grants/revoke";
import type { Slots } from "./concurrency";
import { activeGrants, recordApproval } from "./grants";
import { listProfiles } from "./profiles";
import type { AuthorizeState } from "./state";
import { isWellFormed } from "./syntax";

interface Context {
  request: Request;
  issuer: URL;
  oauth: OAuthHelpers;
  storage: DurableObjectStorage;
  state: AuthorizeState;
}

const json = (body: unknown, status = 200, headers: HeadersInit = {}) => {
  const all = new Headers(headers);
  all.set("Cache-Control", "no-store");
  return Response.json(body, { status, headers: all });
};
const refuse = (status: number, error: string, headers: HeadersInit = {}) => json({ error }, status, headers);
const busy = () => refuse(503, "temporarily_unavailable", { "Retry-After": "5" });

function handler(handle: (context: Context) => Promise<Response>) {
  return async (request: Request, env: Env): Promise<Response> => {
    const issuer = parseIssuer(env.YUGATE_ISSUER);
    const { OWNER: owner, OAUTH_PROVIDER: oauth } = env;
    if (!issuer || !owner || !oauth) throw new Error("authorization handler outside the object");
    return handle({ request, issuer, oauth, storage: owner.storage, state: owner.authorize });
  };
}

/** A handler for a POST of yugate's own page: same origin, with a live owner session, JSON body. */
function ownerPost(handle: (context: Context, body: Record<string, unknown>) => Promise<Response>) {
  return handler(async (context) => {
    const { request, issuer, storage } = context;
    if (!isOwnPagePost(request, issuer)) return refuse(403, "forbidden_origin");
    if (!(await readSession(storage.sql, request))) return refuse(401, "sign_in_required");
    const body: unknown = await request.json().catch(() => null);
    return handle(context, typeof body === "object" && body !== null ? (body as Record<string, unknown>) : {});
  });
}

/**
 * The library's own test for a Client ID Metadata Document URL (`isClientIdMetadataDocumentUrl`, ADR-0009):
 * an `https:` scheme in any case and a raw path. A narrower test here would let a lookup the library makes
 * skip the budget.
 */
function isCimd(clientId: string): boolean {
  try {
    if (new URL(clientId).protocol !== "https:") return false;
  } catch {
    return false;
  }
  const authority = clientId.indexOf("://") + 3;
  if (authority < 3) return false;
  const pathStart = clientId.slice(authority).search(/[/?#]/);
  return pathStart !== -1 && clientId[authority + pathStart] === "/";
}

/**
 * Client ID Metadata Document lookups share a budget; null when it is spent. The lookups of an
 * approval already under way (owner session, passkey assertion) have a budget of their own, so
 * anonymous traffic that fills the first cannot refuse the owner's approval (criterion 13).
 */
const lookingUp = <T>(slots: Slots, clientId: string, fn: () => Promise<T>): Promise<T | null> =>
  isCimd(clientId) ? slots.run(fn) : fn();

const authorize = handler(async ({ request, oauth, storage, state }) => {
  const params = new URL(request.url).searchParams;
  if (!isWellFormed(params)) return errorPage("invalid_request");
  // The page reloads this same URL after signing in.
  if (!(await readSession(storage.sql, request))) return signInPage();

  const clientId = params.get("client_id") as string;
  let looked;
  try {
    looked = await lookingUp(state.cimd, clientId, async () => {
      const authRequest = await oauth.parseAuthRequest(request);
      return { authRequest, facts: await oauth.describeConsent(authRequest) };
    });
  } catch (error) {
    // Never a redirect, also where the library offers one: the page says what happened.
    if (error instanceof AuthorizationError) return errorPage(error.code);
    if (error instanceof CimdFetchError) return errorPage("client_unavailable");
    throw error;
  }
  if (!looked) return busy();

  const { authRequest, facts } = looked;
  const registration = facts.clientDomain === undefined ? "dcr" : "cimd";
  const { handle, headers } = await oauth.beginConsent(authRequest);
  saveConsent(storage.sql, await sha256Hex(handle), {
    request: authRequest,
    clientName: facts.clientName,
    registration,
  });
  const page = consentPage({
    handle,
    facts,
    registration,
    profiles: listProfiles(storage.sql),
    grants: activeGrants(storage.sql, authRequest.clientId),
  });
  for (const cookie of headers.getSetCookie()) page.headers.append("Set-Cookie", cookie);
  return page;
});

/** The posted handle and choice, if the consent is pending and the choice was on offer. */
async function readChoice(storage: DurableObjectStorage, body: Record<string, unknown>) {
  const { handle, profile, revoke } = body;
  if (typeof handle !== "string" || typeof profile !== "string" || !Array.isArray(revoke)) return null;
  const handleHash = await sha256Hex(handle);
  const consent = findConsent(storage.sql, handleHash);
  if (!consent) return null;
  const offered = new Set(activeGrants(storage.sql, consent.request.clientId).map((g) => g.id));
  if (!listProfiles(storage.sql).some((p) => p.id === profile)) return null;
  if (!revoke.every((id): id is string => typeof id === "string" && offered.has(id))) return null;
  const choice: Choice = { profileId: profile, revoke: [...new Set(revoke)] };
  return { handle, handleHash, consent, choice, binding: await bindingHash(handle, consent.request, choice) };
}

const challenge = ownerPost(async ({ issuer, storage }, body) => {
  const chosen = await readChoice(storage, body);
  if (!chosen) return refuse(400, "invalid_choice");
  const options = await authenticationOptions(issuer);
  putConsentChallenge(storage.sql, chosen.handleHash, options.challenge, chosen.binding);
  return json(options);
});

const approve = ownerPost(async (context, body) => {
  if (typeof body.handle !== "string") return refuse(400, "invalid_choice");
  const answer = await context.state.consentLock.run(body.handle, () => complete(context, body));
  return answer ?? busy();
});

async function complete(context: Context, body: Record<string, unknown>): Promise<Response> {
  const { issuer, storage } = context;
  const chosen = await readChoice(storage, body);
  if (!chosen) return refuse(400, "invalid_choice");
  const pending = takeConsentChallenge(storage.sql, chosen.handleHash);
  if (!pending) return refuse(400, "challenge_expired");
  if (pending.binding !== chosen.binding) return refuse(400, "verification_failed");
  const response = body.response as { id?: unknown } | undefined;
  const passkey = typeof response?.id === "string" ? findPasskey(storage.sql, response.id) : null;
  const use = passkey && (await verifyAssertion(issuer, pending.challenge, response, passkey));
  if (!passkey || !use) return refuse(400, "verification_failed");
  recordUse(storage.sql, passkey.id, use.counter, use.backedUp);
  return grant(context, chosen.handle, chosen.handleHash, chosen.consent, chosen.choice);
}

/** The owner's passkey approved `choice` for `consent`: issue the code. */
async function grant(
  { request, oauth, storage, state }: Context,
  handle: string,
  handleHash: string,
  consent: PendingConsent,
  choice: Choice,
): Promise<Response> {
  const grantRef = randomToken();
  let issued;
  try {
    // The approval budget is taken first: when it is full the request is answered busy before anything is consumed and
    // can be tried again. Once inside it, the library's transaction is spent whether or not a grant is issued.
    issued = await lookingUp(state.approvals, consent.request.clientId, async () => {
      // Consumes the library's transaction, bound by cookie to the browser that was shown the page.
      const approved = await oauth.approveConsent(request, handle);
      deleteConsent(storage.sql, handleHash);
      // Looks the client up again: a document that no longer lists the redirect URI is refused.
      const completed = await oauth.completeAuthorization({
        request: approved.request,
        userId: OWNER_ID,
        scope: [SCOPE],
        metadata: { grantRef },
        props: { profileId: choice.profileId, grantRef },
        revokeExistingGrants: false,
      });
      return { redirectTo: completed.redirectTo, headers: approved.headers };
    });
  } catch (error) {
    logError(error, { method: "POST", route: "/authorize/approve", status: 400 });
    return refuse(400, "authorization_failed");
  }
  if (!issued) return busy();

  // The library returns only the redirect: the grant ID is in the code, checked against our mark.
  const grantId = new URL(issued.redirectTo).searchParams.get("code")?.split(":")[1] ?? "";
  const stored = (await new SqliteKV(storage.sql).get(`grant:${OWNER_ID}:${grantId}`, "json")) as {
    metadata?: { grantRef?: unknown };
  } | null;
  if (stored?.metadata?.grantRef !== grantRef) throw new Error("the issued grant is not the one asked for");

  recordApproval(
    storage,
    {
      grantId,
      grantRef,
      clientId: consent.request.clientId,
      profileId: choice.profileId,
      clientName: consent.clientName,
      redirectUri: consent.request.redirectUri,
      registration: consent.registration,
    },
    choice.revoke,
  );
  await cleanUpRevoked(storage, oauth, choice.revoke);
  return json({ redirectTo: issued.redirectTo }, 200, issued.headers);
}

export const authorizeHandlers = {
  "/authorize": authorize,
  "/authorize/challenge": challenge,
  "/authorize/approve": approve,
  "/assets/consent.js": async () => secured(consentScript, "text/javascript; charset=utf-8"),
};
