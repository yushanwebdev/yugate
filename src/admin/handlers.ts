/**
 * The admin API of the command line (001 plan step 5, ADR-0002). Only a live admin session is
 * accepted; anything but a GET also needs a passkey sign-in in the last 10 minutes.
 */
import { sealCredential } from "../connections/credentials";
import { redact } from "../connections/redact";
import { oauthConnection } from "../connections/oauth";
import { choose, prepare, type Refusal } from "../connections/setup";
import { listConnections, saveConnection, type AuthKind } from "../connections/store";
import { issueTicket } from "../connections/tickets";
import { parseApiKeyHeader } from "../connections/api-key-header";
import { discoverTools } from "../connections/upstream";
import { ensureCatalog } from "../mcp/catalog";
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
  // and confirmed (criterion 6, `/admin/connections/confirm`): until then no harness can see it.
  if (!saveConnection(storage, { id, label, url, auth, apiKey, apiKeyHeader, oauth: record, profileIds: record ? [] : profileIds })) return refuse(409, "label_exists");
  return reply({ label, profiles: record ? [] : profileNames, ...(record && { status: "needs_signin" }) }, 201);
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
  return reply(ticket);
});

/** A signed-in connection the owner names, with the profiles they name, or the refusal to send. */
function signedIn({ storage: { sql }, input }: Context) {
  if (typeof input.label !== "string" || !isName(input.label)) return refuse(400, "invalid");
  const id = connectionId(sql, input.label);
  const connection = id === null ? null : connectionById(sql, id);
  if (!connection) return refuse(404, "unknown_connection");
  const named = namedProfiles(sql, input);
  if (named instanceof Response) return named;
  if (connection.status !== "ready") return refuse(409, "needs_signin");
  return { connection, ...named };
}

/** After sign-in: the tools yugate would pass on, and who is in the profiles it would join. Changes nothing a harness sees. */
const tools = admin(async (context) => {
  const found = signedIn(context);
  if (found instanceof Response) return found;
  const { storage, env, mcp } = context;
  let entry;
  try {
    entry = await ensureCatalog({ state: mcp, storage, sql: storage.sql, keks: env }, found.connection);
  } catch (error) {
    logError(error, { route: "/admin/connections/tools" });
    return refuse(502, "upstream_failed");
  }
  // A stale answer is not what the upstream lists now.
  if (!entry || entry.stale) return refuse(502, "upstream_failed");
  const profiles = found.names.map((name) => findProfile(storage.sql, name));
  return reply({ tools: entry.tools.map(({ name, description }) => ({ name, description })), profiles });
});

/** The owner has seen the tools: the connection joins the named profiles (or `default`). */
const confirm = admin(({ storage, input, ...rest }) => {
  const found = signedIn({ storage, input, ...rest });
  if (found instanceof Response) return found;
  storage.transactionSync(() => {
    for (const profile of found.ids) addMember(storage.sql, profile, found.connection.id);
  });
  return reply({ label: found.connection.label, profiles: found.names });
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
