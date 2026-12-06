/**
 * The admin API of the command line (001 plan step 5, ADR-0002). Only a live admin session is
 * accepted; anything but a GET also needs a passkey sign-in in the last 10 minutes.
 */
import { sealCredential } from "../connections/credentials";
import { redact } from "../connections/redact";
import { oauthConnection } from "../connections/oauth";
import { choose, prepare, type Refusal } from "../connections/setup";
import { listConnections, saveConnection, type AuthKind } from "../connections/store";
import { catalogDigest, confirmPending, issuePreview, pendingProfiles, profileNames, profilesDigest, profilesSnapshot, snapshotDigest } from "../connections/pending";
import { sha256Hex } from "../passkeys/session";
import { issueTicket } from "../connections/tickets";
import { parseApiKeyHeader } from "../connections/api-key-header";
import { discoverTools } from "../connections/upstream";
import { freshCatalog } from "../mcp/catalog";
import { connectionById } from "../mcp/connections";
import { CURRENT_KEK_ID, hasKek } from "../crypto/envelope";
import { EgressError } from "../egress/error";
import { checkUrl } from "../egress/url";
import { logError } from "../log/logger";
import { isName } from "../profiles/names";
import {
  addMember,
  connectionId,
  createProfile,
  findProfile,
  listProfiles,
  profileId,
  removeMember,
} from "../profiles/store";
import { admin, reply, refuse, type Context } from "./api";
import { grantHandlers } from "./grants";

const profiles = admin(({ storage: { sql }, method, input }) => {
  if (method === "GET") return reply({ profiles: listProfiles(sql) });
  if (!isName(input.name)) return refuse(400, "invalid_name");
  return createProfile(sql, input.name) ? reply({ name: input.name }, 201) : refuse(409, "profile_exists");
});

function membership(change: "add" | "remove") {
  return admin(({ storage: { sql }, input }) => {
    const profile = typeof input.profile === "string" ? profileId(sql, input.profile) : null;
    if (profile === null) return refuse(404, "unknown_profile");
    const connection = typeof input.connection === "string" ? connectionId(sql, input.connection) : null;
    if (connection === null) return refuse(404, "unknown_connection");
    // A pending OAuth connection joins profiles only by confirmation, after its tools have been shown.
    if (change === "add" && pendingProfiles(sql, connection) !== null) return refuse(409, "pending_confirmation");
    if (change === "add") addMember(sql, profile, connection);
    else if (!removeMember(sql, profile, connection)) return refuse(404, "not_in_profile");
    return reply({ ok: true });
  });
}

/** The URL as the egress guard would check it; its addresses are checked at each request. */
function upstreamUrl(value: unknown, issuer: URL): string | null {
  if (typeof value !== "string" || value.length > 2048 || value.includes("#") || !URL.canParse(value)) return null;
  try {
    return checkUrl(new URL(value), issuer.hostname).href;
  } catch (error) {
    if (error instanceof EgressError) return null;
    throw error;
  }
}

// What an HTTP header can carry, without leading or trailing space.
const API_KEY = /^[\x21-\x7e](?:[\x20-\x7e]{0,4094}[\x21-\x7e])?$/;

/** The profiles a request names (`default` when it names none), as names and ids, or the refusal to send. */
function namedProfiles(sql: SqlStorage, input: Record<string, unknown>): { names: string[]; ids: string[] } | Response {
  const named: unknown = input.profiles ?? [];
  if (!Array.isArray(named)) return refuse(404, "unknown_profile");
  const names = [...new Set<unknown>(named.length ? named : ["default"])];
  const ids: string[] = [];
  for (const name of names) {
    const id = typeof name === "string" ? profileId(sql, name) : null;
    if (id === null) return refuse(404, "unknown_profile");
    ids.push(id);
  }
  return { names: names as string[], ids };
}

/** The checked request to add a connection, or the refusal to send. Nothing is sent or saved. */
function connectionRequest({ env, issuer, storage: { sql }, input }: Context) {
  const { label, auth, apiKey } = input;
  if (!isName(label)) return refuse(400, "invalid_label");
  if (connectionId(sql, label) !== null) return refuse(409, "label_exists");
  const url = upstreamUrl(input.url, issuer);
  if (url === null) return refuse(400, "invalid_url");
  if (auth !== "api_key" && auth !== "none" && auth !== "oauth") return refuse(400, "unsupported_auth");
  let oauth: { clientId: string | null; clientSecret: string | null } | null = null;
  if (auth === "oauth") {
    const { oauthClientId, clientSecret } = input;
    if (oauthClientId !== undefined && (typeof oauthClientId !== "string" || !API_KEY.test(oauthClientId))) return refuse(400, "invalid_client_id");
    if (clientSecret !== undefined && (typeof clientSecret !== "string" || !API_KEY.test(clientSecret))) return refuse(400, "invalid_client_secret");
    if (clientSecret !== undefined && oauthClientId === undefined) return refuse(400, "invalid_client_id");
    oauth = { clientId: (oauthClientId as string | undefined) ?? null, clientSecret: (clientSecret as string | undefined) ?? null };
  }
  let key: string | null = null;
  let apiKeyHeader: string | null = null;
  if (input.apiKeyHeader !== undefined) {
    const parsed = auth === "api_key" ? parseApiKeyHeader(input.apiKeyHeader) : undefined;
    if (parsed === undefined) return refuse(400, "invalid_api_key_header");
    apiKeyHeader = parsed;
  }
  if (auth === "api_key") {
    if (typeof apiKey !== "string" || !API_KEY.test(apiKey)) return refuse(400, "invalid_api_key");
    if (!hasKek(env, CURRENT_KEK_ID)) return refuse(503, "kek_missing", { kekId: CURRENT_KEK_ID });
    key = apiKey;
  }
  const named = namedProfiles(sql, input);
  if (named instanceof Response) return named;
  return { label, url, auth: auth as AuthKind, key, apiKeyHeader, oauth, profileNames: named.names, profileIds: named.ids };
}

const refusal = ({ status, error, extra }: Refusal) => refuse(status, error, extra);
const isRefusal = (value: object): value is Refusal => "error" in value;

const connections = admin(async (context) => {
  const { env, storage, method, mcp, issuer } = context;
  if (method === "GET") return reply({ connections: listConnections(storage.sql, env) });
  const wanted = connectionRequest(context);
  if (wanted instanceof Response) return wanted;
  const { label, url, auth, key, apiKeyHeader, oauth, profileNames, profileIds } = wanted;
  const id = crypto.randomUUID().replaceAll("-", "");
  let record;
  if (oauth) {
    const chosen = await choose(mcp, url, issuer, oauth);
    if (isRefusal(chosen)) return refusal(chosen);
    record = await prepare(mcp, env, chosen, oauth, issuer, id, label);
    if (isRefusal(record)) return refusal(record);
  }
  const apiKey = key === null ? null : await sealCredential(env, id, "api_key", key);
  // An OAuth connection joins no profile until its tools have been shown to the owner after sign-in
  // and confirmed (criterion 6, `/admin/connections/confirm`): until then no harness can see it. The
  // profiles it was added for are kept, and are the only ones the confirmation can use.
  const saved = saveConnection(storage, {
    id, label, url, auth, apiKey, apiKeyHeader, oauth: record,
    profileIds: record ? [] : profileIds,
    ...(record && { pendingProfileIds: profileIds }),
  });
  if (!saved) return refuse(409, "label_exists");
  return reply({ label, profiles: record ? [] : profileNames, ...(record && { status: "needs_signin", pendingProfiles: profileNames }) }, 201);
});

/** What the owner confirms: the upstream's tools, and who else is in the profiles it would join. */
const preview = admin(async (context) => {
  const wanted = connectionRequest(context);
  if (wanted instanceof Response) return wanted;
  const { url, key, apiKeyHeader, oauth, profileNames } = wanted;
  const profiles = profileNames.map((name) => findProfile(context.storage.sql, name));
  if (oauth) {
    // An OAuth upstream shows no tools before sign-in; the owner confirms who yugate would be.
    const chosen = await choose(context.mcp, url, context.issuer, oauth);
    if (isRefusal(chosen)) return refusal(chosen);
    return reply({
      tools: [],
      oauth: { issuer: chosen.found.issuer, registration: chosen.registration, issAdvertised: chosen.found.issAdvertised },
      profiles,
    });
  }
  let tools;
  try {
    tools = await discoverTools(url, key, apiKeyHeader);
  } catch (error) {
    // The upstream's own message may repeat the key: only the class of the failure is passed on.
    logError(error, { route: "/admin/connections/preview" });
    return refuse(502, "upstream_failed", error instanceof EgressError ? { reason: error.code } : {});
  }
  return reply({ tools: redact(tools, key === null ? [] : [key]), profiles });
});

/** A single-use link for the passkey page that starts the sign-in of one OAuth connection. */
const signin = admin(async ({ storage: { sql }, issuer, input }) => {
  if (typeof input.label !== "string" || !isName(input.label)) return refuse(400, "invalid");
  const id = connectionId(sql, input.label);
  if (id === null) return refuse(404, "unknown_connection");
  const connection = oauthConnection(sql, id);
  if (!connection) return refuse(400, "not_oauth");
  const ticket = await issueTicket(sql, issuer, { purpose: "signin", connectionId: id, grantId: null, generation: connection.generation });
  if (ticket === null) return refuse(409, "connection_changed");
  // What `connection confirm` will apply, so that the command line can print it.
  const pending = pendingProfiles(sql, id);
  return reply({ ...ticket, pendingProfiles: pending === null ? null : profileNames(sql, pending) });
});

/**
 * A signed-in OAuth connection that is waiting for the owner's confirmation, with the profiles it was added
 * for, or the refusal to send. A `profiles` the request names must be those profiles: they are fixed when the
 * connection is added.
 */
function pendingConnection({ storage: { sql }, input }: Context) {
  if (typeof input.label !== "string" || !isName(input.label)) return refuse(400, "invalid");
  const id = connectionId(sql, input.label);
  const connection = id === null ? null : connectionById(sql, id);
  if (!connection) return refuse(404, "unknown_connection");
  // `profiles`, when given, is a list of names: anything else is a malformed request, not an absent one.
  if (input.profiles !== undefined && !Array.isArray(input.profiles)) return refuse(400, "invalid");
  const named = Array.isArray(input.profiles) && input.profiles.length ? namedProfiles(sql, input) : null;
  if (named instanceof Response) return named;
  if (connection.status !== "ready") return refuse(409, "needs_signin");
  const ids = pendingProfiles(sql, connection.id);
  if (ids === null) return refuse(409, "not_pending");
  if (named && (named.ids.length !== ids.length || named.ids.some((profile) => !ids.includes(profile)))) return refuse(409, "profiles_changed");
  return { connection, ids };
}

/** The tools yugate would pass on, once the upstream has answered, or the refusal to send. */
async function shownTools({ storage, env, mcp }: Context, connection: NonNullable<ReturnType<typeof connectionById>>, route: string) {
  let entry;
  try {
    entry = await freshCatalog({ state: mcp, storage, sql: storage.sql, keks: env }, connection);
  } catch (error) {
    logError(error, { route });
    return refuse(502, "upstream_failed");
  }
  return entry.tools;
}

/**
 * After sign-in: the tools yugate would pass on, and who is in the profiles it would join. Changes nothing a
 * harness sees. The answer carries the preview token that `confirm` needs, bound to what is shown here.
 */
const tools = admin(async (context) => {
  const found = pendingConnection(context);
  if (found instanceof Response) return found;
  const shown = await shownTools(context, found.connection, "/admin/connections/tools");
  if (shown instanceof Response) return shown;
  const { sql } = context.storage;
  const catalog = await catalogDigest(shown);
  // One snapshot, taken with nothing awaited after it: what the response shows is what the token binds.
  const profiles = profilesSnapshot(sql, found.ids);
  const previewToken = await issuePreview(sql, {
    connectionId: found.connection.id,
    generation: found.connection.generation,
    catalog,
    profiles: snapshotDigest(profiles),
  });
  return reply({ tools: shown.map(({ name, description }) => ({ name, description })), profiles, previewToken });
});

/**
 * The owner has seen the tools: the connection joins the profiles it was added for. Needs the preview token of
 * `tools`, and is refused when the tools, the profiles or who is in them are not as they were shown.
 */
const confirm = admin(async (context) => {
  const found = pendingConnection(context);
  if (found instanceof Response) return found;
  const { storage, input } = context;
  if (typeof input.previewToken !== "string" || input.previewToken.length > 256) return refuse(409, "preview_required");
  const tokenHash = await sha256Hex(input.previewToken);
  const shown = await shownTools(context, found.connection, "/admin/connections/confirm");
  if (shown instanceof Response) return shown;
  const catalog = await catalogDigest(shown);
  const { sql } = storage;
  // Nothing awaits from here to the write: what is checked is what is written.
  const outcome = storage.transactionSync(() => {
    const now = connectionById(sql, found.connection.id);
    return now === null ? null : confirmPending(sql, now, tokenHash, { catalog, profiles: profilesDigest(sql, pendingProfiles(sql, now.id) ?? []) });
  });
  if (outcome === null) return refuse(404, "unknown_connection");
  if (!outcome.ok) return refuse(409, outcome.error);
  return reply({ label: found.connection.label, profiles: profileNames(sql, outcome.profileIds) });
});

export const adminHandlers = {
  "/admin/profiles": profiles,
  "/admin/profiles/add": membership("add"),
  "/admin/profiles/remove": membership("remove"),
  "/admin/connections": connections,
  "/admin/connections/preview": preview,
  "/admin/connections/signin": signin,
  "/admin/connections/tools": tools,
  "/admin/connections/confirm": confirm,
  ...grantHandlers,
};
