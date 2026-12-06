/**
 * Every request to `/token` (001 plan step 6, ADR-0006, ADR-0009): authorization codes, refresh
 * tokens and the library's own revocation requests (RFC 7009), under a per-grant lock.
 *
 * Before the library sees a request, yugate checks what it can from its own records and answers
 * for itself when it can: a request for a grant yugate has no record of, that is revoked or over
 * its lifetime, or that names a client other than the grant's, never reaches the library's client
 * lookup, so no anonymous request makes yugate fetch a Client ID Metadata Document. The only way to
 * the library is through `locked()`: a request the wrapper cannot read the same way the library
 * does (a repeated parameter, an empty client parameter, a body that is not a form) is refused here,
 * never forwarded. After the library answered, a grant revoked meanwhile is cleaned up again and
 * the tokens it just issued are not returned.
 */
import type { OAuthHelpers } from "@cloudflare/workers-oauth-provider";
import { endedBy } from "../grants/lifetime";
import { cleanUpRevoked, markRevoked, type Reason } from "../grants/revoke";
import { logError } from "../log/logger";
import { SCOPE } from "../oauth/scope";
import { MCP_TOKEN_SHAPE, OWNER_ID } from "../oauth/token-shape";
import { sha256Hex } from "../passkeys/session";
import { judge } from "./refresh";
import type { TokenState } from "./state";

export interface TokenDeps {
  storage: DurableObjectStorage;
  oauth: OAuthHelpers;
  state: TokenState;
  /** The OAuth library's own handling of the request. */
  forward: (request: Request) => Promise<Response>;
  now?: () => number;
}

const headers = { "Cache-Control": "no-store", Pragma: "no-cache" };
const oauthError = (status: number, error: string, description: string, extra: HeadersInit = {}) =>
  Response.json({ error, error_description: description }, { status, headers: { ...headers, ...extra } });
const invalidGrant = (description = "Invalid grant") => oauthError(400, "invalid_grant", description);
/** RFC 7009: revoking what is not there, or not yours, is answered like a success. */
const revoked = () => new Response("", { status: 200, headers });

interface Meta {
  created_at: number;
  last_seen_at: number | null;
  revoked_at: number | null;
  rotated_at: number | null;
  predecessor_used: number | null;
}

interface LibraryGrant {
  clientId?: string;
  authCodeId?: string;
  authCodeWrappedKey?: string;
  refreshTokenId?: string;
  previousRefreshTokenId?: string;
}

const readMeta = (sql: SqlStorage, grantId: string): Meta | undefined =>
  sql
    .exec<Meta & Record<string, SqlStorageValue>>(
      "SELECT created_at, last_seen_at, revoked_at, rotated_at, predecessor_used FROM grant_meta WHERE grant_id = ?",
      grantId,
    )
    .toArray()[0];

function readLibraryGrant(sql: SqlStorage, grantId: string, now: number): LibraryGrant | null {
  const [row] = sql
    .exec<{ v: string }>("SELECT v FROM oauth_kv WHERE k = ? AND (exp IS NULL OR exp > ?)", `grant:${OWNER_ID}:${grantId}`, Math.floor(now / 1000))
    .toArray();
  return row ? (JSON.parse(row.v) as LibraryGrant) : null;
}

/** The library drops empty values of these before it looks for repeats (ADR-0009): refused here. */
const CLIENT_AUTH_PARAMETERS = ["client_id", "client_secret", "client_assertion", "client_assertion_type"];

type Basic = { kind: "none" } | { kind: "malformed" } | { kind: "credentials"; clientId: string };

/** The `Authorization: Basic` header the way the library reads it, so the two see the same client. */
function parseBasic(header: string | null): Basic {
  if (!header) return { kind: "none" };
  const schemeEnd = header.search(/[ \t]/);
  if ((schemeEnd === -1 ? header : header.slice(0, schemeEnd)).toLowerCase() !== "basic") return { kind: "none" };
  if (schemeEnd === -1) return { kind: "malformed" };
  const encoded = header.slice(schemeEnd).trim();
  if (!encoded || /[ \t]/.test(encoded)) return { kind: "malformed" };
  try {
    const credentials = atob(encoded);
    const separator = credentials.indexOf(":");
    if (separator === -1) return { kind: "malformed" };
    return { kind: "credentials", clientId: decodeURIComponent(credentials.slice(0, separator).replaceAll("+", " ")) };
  } catch {
    return { kind: "malformed" };
  }
}

export async function handleToken(request: Request, deps: TokenDeps): Promise<Response> {
  const type = (request.headers.get("Content-Type") ?? "").split(";")[0]?.trim().toLowerCase();
  if (type !== "application/x-www-form-urlencoded") {
    return oauthError(400, "invalid_request", "Content-Type must be application/x-www-form-urlencoded");
  }
  const text = await request.text();
  const params = new URLSearchParams(text);
  const again = () => new Request(request.url, { method: request.method, headers: request.headers, body: text });
  // The library would drop an empty `client_id` before it counts repeats: a body read two ways is refused.
  const seen = new Set<string>();
  for (const key of params.keys()) {
    if (seen.has(key)) return oauthError(400, "invalid_request", `Request parameter "${key}" must not be repeated`);
    seen.add(key);
  }
  if (CLIENT_AUTH_PARAMETERS.some((key) => params.get(key) === "")) {
    return oauthError(400, "invalid_request", "A client parameter must not be empty");
  }
  const basic = parseBasic(request.headers.get("Authorization"));
  if (basic.kind === "malformed") {
    return oauthError(401, "invalid_client", "Client authentication failed: invalid Basic credentials", { "WWW-Authenticate": 'Basic realm="OAuth", charset="UTF-8"' });
  }
  const bodyClient = params.get("client_id") ?? undefined;
  if (basic.kind === "credentials" && CLIENT_AUTH_PARAMETERS.some((key) => params.has(key))) {
    return oauthError(400, "invalid_request", "Client must not use multiple authentication methods");
  }
  // The library names the client of an assertion by its issuer: yugate cannot check that one.
  if (params.has("client_assertion") && !bodyClient) {
    return oauthError(400, "invalid_request", "client_id is required with a client assertion");
  }
  const clientId = basic.kind === "credentials" ? basic.clientId : bodyClient;

  const grantType = params.get("grant_type");
  const token = params.get("token");
  let kind: "code" | "refresh" | "revoke";
  let value: string | null;
  if (grantType === "authorization_code") [kind, value] = ["code", params.get("code")];
  else if (grantType === "refresh_token") [kind, value] = ["refresh", params.get("refresh_token")];
  else if (!grantType && token) [kind, value] = ["revoke", token];
  else return oauthError(400, "unsupported_grant_type", "Grant type not supported");

  if (kind !== "revoke") {
    if (!value) return oauthError(400, "invalid_request", `${kind === "code" ? "Authorization code" : "Refresh token"} is required`);
    // A grant's reach is its profile, chosen on the consent page; a token request cannot change it.
    if (params.has("profile")) return oauthError(400, "invalid_request", "A profile cannot be requested");
    const scopes = (params.get("scope") ?? "").split(" ").filter(Boolean);
    if (scopes.some((scope) => scope !== SCOPE)) return oauthError(400, "invalid_scope", "Scope beyond the grant's");
  }
  if (!value || !MCP_TOKEN_SHAPE.test(value)) return kind === "revoke" ? revoked() : invalidGrant("Invalid token format");
  const grantId = value.split(":")[1] as string;

  const answer = await deps.state.grants.run(grantId, () => locked({ kind, value, grantId, params, clientId, again, deps }));
  return answer ?? oauthError(503, "temporarily_unavailable", "Try again shortly", { "Retry-After": "5" });
}

interface Call {
  kind: "code" | "refresh" | "revoke";
  value: string;
  grantId: string;
  params: URLSearchParams;
  /** The client the request names, by Basic header or body; undefined when it names none. */
  clientId: string | undefined;
  again: () => Request;
  deps: TokenDeps;
}

async function locked({ kind, value, grantId, clientId, again, deps }: Call): Promise<Response> {
  const { storage, oauth, forward } = deps;
  const sql = storage.sql;
  const now = (deps.now ?? Date.now)();
  const refuse = () => (kind === "revoke" ? revoked() : invalidGrant());
  const end = async (reason: Reason) => {
    markRevoked(sql, grantId, reason, now);
    await cleanUpRevoked(storage, oauth, [grantId]);
  };

  const meta = readMeta(sql, grantId);
  if (!meta || meta.revoked_at !== null) return refuse();
  if (endedBy({ createdAt: meta.created_at, lastSeenAt: meta.last_seen_at }, now)) {
    await end("expired");
    return refuse();
  }
  const library = readLibraryGrant(sql, grantId, now);
  if (!library) {
    await end("library");
    return refuse();
  }
  // The library fetches a client's metadata document before it compares clients: compare first.
  if (clientId !== undefined && clientId !== library.clientId) return refuse();
  const hash = await sha256Hex(value);

  if (kind === "revoke") return revocation(deps, again, grantId, library, hash, clientId, now);

  let replaced: string | undefined;
  let retry = false;
  if (kind === "code") {
    if (library.authCodeId === hash && !library.authCodeWrappedKey && clientId === library.clientId) {
      await end("code_reuse");
      return invalidGrant("Authorization code already used");
    }
  } else {
    const retired = new Set(
      sql.exec<{ token_hash: string }>("SELECT token_hash FROM retired_refresh WHERE grant_id = ?", grantId).toArray().map((r) => r.token_hash),
    );
    const verdict = judge(
      hash,
      { current: library.refreshTokenId, previous: library.previousRefreshTokenId },
      { rotatedAt: meta.rotated_at, predecessorUsed: meta.predecessor_used === 1 },
      retired,
      now,
    );
    if (verdict === "reuse") {
      await end("refresh_reuse");
      return invalidGrant("Invalid refresh token");
    }
    if (verdict === "unknown") return invalidGrant("Invalid refresh token");
    retry = verdict === "retry";
    // The token this request replaces: the one presented, or, on a retry, the one the lost response carried.
    replaced = retry ? library.refreshTokenId : hash;
  }

  const response = await forward(again());

  // Revoked, or ended by an alarm, while the library worked: whatever it issued is not handed out.
  const after = readMeta(sql, grantId);
  if (!after || after.revoked_at !== null) {
    await cleanUpRevoked(storage, oauth, [grantId]);
    return refuse();
  }
  if (!readLibraryGrant(sql, grantId, now)) {
    await end("library");
    return response;
  }
  if (response.status !== 200) return response;
  storage.transactionSync(() => {
    if (kind === "code") {
      sql.exec("UPDATE grant_meta SET last_seen_at = ? WHERE grant_id = ?", now, grantId);
      return;
    }
    if (replaced) {
      sql.exec("INSERT OR REPLACE INTO retired_refresh (grant_id, token_hash, retired_at) VALUES (?, ?, ?)", grantId, replaced, now);
      // Every retired hash stays until the grant ends (90 days at most): `cleanUpRevoked` deletes them with it.
    }
    sql.exec(
      "UPDATE grant_meta SET last_seen_at = ?, rotated_at = ?, predecessor_used = ? WHERE grant_id = ?",
      now, now, retry ? 1 : 0, grantId,
    );
  });
  return response;
}

/**
 * The library's revocation of a token (RFC 7009). Revoking a refresh token revokes the grant, and
 * the library's cleanup can fail half-way: when the client that owns it asked, yugate's marker is set
 * whatever the library managed, so the grant is refused from then on.
 */
async function revocation(
  { storage, oauth, forward }: TokenDeps,
  again: () => Request,
  grantId: string,
  library: LibraryGrant,
  hash: string,
  clientId: string | undefined,
  now: number,
): Promise<Response> {
  const sql = storage.sql;
  const isRefresh = hash === library.refreshTokenId || hash === library.previousRefreshTokenId;
  const owned = isRefresh && clientId !== undefined && clientId === library.clientId;
  let response: Response | undefined;
  let failure: unknown;
  try {
    response = await forward(again());
  } catch (error) {
    failure = error;
  }
  const gone = readLibraryGrant(sql, grantId, now) === null;
  // Gone from the library: nothing of it can be used, whoever asked. Failed part-way: the owner's client asked.
  if (gone || (owned && (failure !== undefined || (response && response.status >= 500)))) {
    if (failure !== undefined) logError(failure, { code: "revoke_request_failed", grantId });
    markRevoked(sql, grantId, "client_revoked", now);
    await cleanUpRevoked(storage, oauth, [grantId]);
    return revoked();
  }
  if (failure !== undefined) throw failure;
  return response as Response;
}
