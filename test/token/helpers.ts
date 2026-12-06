// Grants and token requests for the step 6 tests: approved through the consent route as the owner.
import { ISSUER } from "../helpers";
import { approve, openConsent, redeem, rows, type Owner, type Tokens, REDIRECT, VERIFIER } from "../authorize/helpers";

export { asOwner, mcpStatus, rows, REDIRECT, VERIFIER, type Owner, type Tokens } from "../authorize/helpers";

export const MINUTE = 60_000;
export const DAY = 24 * 60 * MINUTE;

export interface Grant {
  clientId: string;
  grantId: string;
  tokens: Tokens;
}

/** One approval of `clientId` (a new Dynamic Client Registration client by default), its code redeemed. */
export async function newGrant(owner: Owner, clientId?: string, profile = "default"): Promise<Grant> {
  const client = clientId ?? (await owner.register());
  const { handle } = await openConsent(owner, client);
  const { redirectTo } = await (await approve(owner, { handle, profile })).json<{ redirectTo: string }>();
  const tokens = await redeem(owner, client, redirectTo);
  return { clientId: client, grantId: tokens.access_token.split(":")[1] as string, tokens };
}

/** A grant approved but whose code is not redeemed yet. */
export async function approvedCode(owner: Owner, clientId: string): Promise<string> {
  const { handle } = await openConsent(owner, clientId);
  const { redirectTo } = await (await approve(owner, { handle })).json<{ redirectTo: string }>();
  return new URL(redirectTo).searchParams.get("code") as string;
}

export function tokenRequest(owner: Owner, params: Record<string, string>, headers: Record<string, string> = {}) {
  return owner.instance.fetch(
    new Request(`${ISSUER}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", ...headers },
      body: new URLSearchParams(params).toString(),
    }),
  );
}

export const refresh = (owner: Owner, clientId: string, refreshToken: string, extra: Record<string, string> = {}) =>
  tokenRequest(owner, { grant_type: "refresh_token", client_id: clientId, refresh_token: refreshToken, ...extra });

export const redeemCode = (owner: Owner, clientId: string, code: string) =>
  tokenRequest(owner, {
    grant_type: "authorization_code", code, client_id: clientId, redirect_uri: REDIRECT, code_verifier: VERIFIER,
  });

/** RFC 7009: the library's own revocation request, served at `/token`. */
export const revocation = (owner: Owner, clientId: string, token: string, hint?: string) =>
  tokenRequest(owner, { client_id: clientId, token, ...(hint && { token_type_hint: hint }) });

/** A refresh that must succeed, as the next pair of tokens. */
export async function rotate(owner: Owner, grant: Grant, refreshToken: string): Promise<Tokens> {
  const response = await refresh(owner, grant.clientId, refreshToken);
  if (response.status !== 200) throw new Error(`refresh: ${response.status} ${await response.text()}`);
  return response.json<Tokens>();
}

export interface Meta {
  grant_id: string;
  revoked_at: number | null;
  revoke_reason: string | null;
  cleanup_done_at: number | null;
  cleanup_attempts: number;
  created_at: number;
  last_seen_at: number | null;
  rotated_at: number | null;
  predecessor_used: number | null;
}

export const meta = (owner: Owner, grantId: string): Meta =>
  rows<Meta & Record<string, SqlStorageValue>>(owner, "SELECT * FROM grant_meta WHERE grant_id = ?", grantId)[0] as Meta;

/** Library keys left for a grant: its stored grant and its tokens. */
export const keysOf = (owner: Owner, grantId: string): string[] =>
  rows<{ k: string }>(owner, "SELECT k FROM oauth_kv WHERE k = ? OR k LIKE ? ORDER BY k", `grant:owner:${grantId}`, `token:owner:${grantId}:%`)
    .map((r) => r.k);

/** Moves a grant's clock back: the times the wrapper reads are in `grant_meta`. */
export function age(owner: Owner, grantId: string, ms: { created?: number; seen?: number; rotated?: number }) {
  const sql = owner.state.storage.sql;
  if (ms.created) sql.exec("UPDATE grant_meta SET created_at = created_at - ? WHERE grant_id = ?", ms.created, grantId);
  if (ms.seen) sql.exec("UPDATE grant_meta SET last_seen_at = COALESCE(last_seen_at, created_at) - ? WHERE grant_id = ?", ms.seen, grantId);
  if (ms.rotated) sql.exec("UPDATE grant_meta SET rotated_at = rotated_at - ? WHERE grant_id = ?", ms.rotated, grantId);
}

export const errorOf = async (response: Response) => (await response.json<{ error?: string }>()).error;
