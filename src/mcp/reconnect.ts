/**
 * Reconnect elicitation (001 plan step 9, criterion 11, ADR-0011): a call to a connection whose
 * sign-in has ended answers per protocol era.
 *
 * - 2026-07-28, URL elicitation declared in the request's `_meta`: an `input_required` result with a
 *   URL request and a sealed `requestState`.
 * - 2025-11-25, URL elicitation declared at `initialize` (remembered per grant in `client_caps`):
 *   error -32042 with one URL elicitation.
 * - Everything else, 2025-06-18 included: the plain error naming `yugate connection signin <label>`.
 *
 * The link is a reconnect ticket (`src/connections/tickets.ts`): single use, 10 minutes, bound to the
 * connection, the grant and the connection's generation. `requestState` comes back from the client,
 * so it is AES-GCM sealed under a key derived from the key-encryption key, bound to the grant and to
 * the call, and refused when it does not open, has expired, or is presented for another call.
 */
import {
  CLIENT_CAPABILITIES_META_KEY,
  inputRequired,
  ProtocolError,
  ProtocolErrorCode,
  UrlElicitationRequiredError,
} from "@modelcontextprotocol/server";
import { issueTicket, RECONNECT_TICKET_MS } from "../connections/tickets";
import { CURRENT_KEK_ID, hasKek, type KekSource } from "../crypto/envelope";
import { log, logError } from "../log/logger";
import { sha256Hex } from "../passkeys/session";
import { connectionById, type ConnectionInfo } from "./connections";
import type { McpState } from "./state";

type Json = Record<string, unknown>;
const isRecord = (value: unknown): value is Json => typeof value === "object" && value !== null && !Array.isArray(value);

const INFO = new TextEncoder().encode("yugate/request-state/v1");
const aad = (grantId: string) => new TextEncoder().encode(`yugate/request-state/v1:${grantId}`);

/** The first 2025 revision that has URL-mode elicitation. */
const URL_MODE_SINCE = "2025-11-25";

/** What a `requestState` says: which grant it was given to, for which call, until when. */
export interface StatePayload {
  grantId: string;
  connectionId: string;
  /** `callDigest` of the tool name and arguments. */
  call: string;
  expiresAt: number;
}

const canonical = (value: unknown): unknown =>
  Array.isArray(value)
    ? value.map(canonical)
    : isRecord(value)
      ? Object.fromEntries(Object.keys(value).sort().map((key) => [key, canonical(value[key])]))
      : value;

/** The digest that binds a `requestState` to one call: the same name and arguments, in any key order. */
export const callDigest = (name: string, args: unknown): Promise<string> => sha256Hex(JSON.stringify([name, canonical(args ?? {})]));

const toBase64Url = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
const fromBase64Url = (text: string) => Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));

/** The sealing key for `requestState`: derived from the current key-encryption key, never stored. Null when there is none. */
async function stateKey(keks: KekSource): Promise<CryptoKey | null> {
  if (!hasKek(keks, CURRENT_KEK_ID)) return null;
  const secret = (keks as Record<string, string>)[`YUGATE_KEK_${CURRENT_KEK_ID.toUpperCase()}`] as string;
  const raw = fromBase64Url(secret.replace(/=+$/, ""));
  const base = await crypto.subtle.importKey("raw", raw, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: INFO },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/** Seals a state: `<iv>.<ciphertext>`, the grant authenticated as associated data. Throws when no key is configured. */
export async function mintState(keks: KekSource, payload: StatePayload): Promise<string> {
  const key = await stateKey(keks);
  if (!key) throw new Error("no key for requestState");
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const body = new TextEncoder().encode(JSON.stringify([payload.grantId, payload.connectionId, payload.call, payload.expiresAt]));
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad(payload.grantId) }, key, body));
  return `${toBase64Url(iv)}.${toBase64Url(sealed)}`;
}

/** The payload of a state presented by `grantId`, or null: modified, made for another grant, expired, or unreadable. */
export async function readState(keks: KekSource, grantId: string, state: string, now = Date.now()): Promise<StatePayload | null> {
  try {
    const key = await stateKey(keks);
    const [iv, sealed, extra] = state.split(".");
    if (!key || !iv || !sealed || extra !== undefined) return null;
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase64Url(iv), additionalData: aad(grantId) }, key, fromBase64Url(sealed));
    const [g, c, t, x] = JSON.parse(new TextDecoder().decode(plain)) as unknown[];
    if (g !== grantId || typeof c !== "string" || typeof t !== "string" || typeof x !== "number" || x <= now) return null;
    return { grantId: g, connectionId: c, call: t, expiresAt: x };
  } catch {
    return null;
  }
}

const refusedState = () => new ProtocolError(ProtocolErrorCode.InvalidParams, "The requestState is not valid for this call. Call the tool again without it.");

/** Opens the `requestState` a retry carries and checks it was made for this grant and this call. Throws -32602 when not. */
export async function checkState(
  keks: KekSource,
  grantId: string,
  state: unknown,
  call: { connectionId: string; name: string; args: unknown },
): Promise<void> {
  if (state === undefined) return;
  const opened = typeof state === "string" ? await readState(keks, grantId, state) : null;
  if (!opened || opened.connectionId !== call.connectionId || opened.call !== (await callDigest(call.name, call.args))) throw refusedState();
}

/** The part of a request's context this module reads. */
export interface ReconnectContext {
  mcpReq: { envelope?: Record<string, unknown>; requestState?: () => unknown };
}

export interface ReconnectRequest {
  state: McpState;
  sql: SqlStorage;
  keks: KekSource;
  issuer: URL;
  era: "legacy" | "modern" | undefined;
  grantId: string;
  connection: ConnectionInfo;
  /** What the harness called: the exposed tool name and its arguments. */
  call: { name: string; args: unknown };
  /** The plain error, for harnesses that cannot be given a link. */
  plain: Json;
  ctx: ReconnectContext;
  /** For the metadata log. */
  outcome: { code?: string };
}

/** Whether URL-mode elicitation was declared: in this request's `_meta` (2026), or at `initialize` (2025-11-25). */
function urlDeclared({ era, sql, grantId, ctx }: Pick<ReconnectRequest, "era" | "sql" | "grantId" | "ctx">): boolean {
  if (era === "modern") {
    const caps = ctx.mcpReq.envelope?.[CLIENT_CAPABILITIES_META_KEY];
    return isRecord(caps) && isRecord(caps.elicitation) && isRecord(caps.elicitation.url);
  }
  const [row] = sql
    .exec<{ protocol_version: string; url_elicitation: number }>("SELECT protocol_version, url_elicitation FROM client_caps WHERE grant_id = ?", grantId)
    .toArray();
  // Unknown means not declared; 2025-06-18 has no URL mode whatever it sent.
  return row !== undefined && row.url_elicitation === 1 && row.protocol_version >= URL_MODE_SINCE;
}

/**
 * The answer to a call whose connection needs signing in: a result (the plain error, or the 2026
 * `input_required`), or a thrown -32042 on 2025-11-25.
 */
export async function reconnectAnswer(request: ReconnectRequest): Promise<Json> {
  const { state, sql, keks, issuer, grantId, connection, call, plain, outcome } = request;
  const plainError = (code: string) => {
    outcome.code = code;
    return plain;
  };
  if (connection.kind !== "oauth" || !urlDeclared(request)) return plainError("needs_signin");
  // A harness that keeps calling a dead connection is not given a new link each time.
  if (state.reconnects.take(grantId) > 0) return plainError("reconnect_limited");
  const current = connectionById(sql, connection.id);
  if (!current || current.kind !== "oauth") return plainError("needs_signin");

  let url: string;
  let requestState: string | undefined;
  try {
    if (request.era === "modern") {
      requestState = await mintState(keks, {
        grantId,
        connectionId: connection.id,
        call: await callDigest(call.name, call.args),
        expiresAt: Date.now() + RECONNECT_TICKET_MS,
      });
    }
    ({ url } = await issueTicket(sql, issuer, { purpose: "reconnect", connectionId: connection.id, grantId, generation: current.generation }));
  } catch (error) {
    // No key to seal the state with, or no row to write: the harness still learns what to do.
    logError(error, { code: "reconnect_failed" });
    return plainError("needs_signin");
  }
  outcome.code = "reconnect_offered";
  log("upstream", { code: "reconnect_offered", connection: connection.label });
  const message = `Connection ${connection.label} (${new URL(connection.url).origin}) needs to be signed in again. Open the link, confirm with your passkey, then retry.`;
  if (request.era === "modern") {
    return inputRequired({ inputRequests: { reconnect: inputRequired.elicitUrl({ message, url }) }, requestState }) as unknown as Json;
  }
  throw new UrlElicitationRequiredError(
    [{ mode: "url", elicitationId: crypto.randomUUID(), url, message }],
    `Connection ${connection.label} needs to be signed in again.`,
  );
}
