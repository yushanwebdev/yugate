/**
 * The admin API of the command line (001 plan step 5, ADR-0002). Only a live admin session is
 * accepted; anything but a GET also needs a passkey sign-in in the last 10 minutes.
 */
import { parseIssuer } from "../admission";
import { sealCredential } from "../connections/credentials";
import { redact } from "../connections/redact";
import { listConnections, saveConnection, type AuthKind } from "../connections/store";
import { discoverTools } from "../connections/upstream";
import { CURRENT_KEK_ID, hasKek } from "../crypto/envelope";
import { EgressError } from "../egress/error";
import { checkUrl } from "../egress/url";
import type { Env } from "../env";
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
import { readAdminSession, STEP_UP_MS } from "./session";

interface Context {
  env: Env;
  issuer: URL;
  storage: DurableObjectStorage;
  method: string;
  input: Record<string, unknown>;
}

const reply = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  Response.json(body, { status, headers: { "Cache-Control": "no-store", ...headers } });
const refuse = (status: number, error: string, extra: Record<string, string> = {}) =>
  reply({ error, ...extra }, status, status === 401 ? { "WWW-Authenticate": "Bearer" } : {});

function admin(handle: (context: Context) => Response | Promise<Response>) {
  return async (request: Request, env: Env): Promise<Response> => {
    const issuer = parseIssuer(env.YUGATE_ISSUER);
    const owner = env.OWNER;
    if (!issuer || !owner) throw new Error("admin handler outside the object");
    const session = await readAdminSession(owner.storage.sql, request);
    if (!session) return refuse(401, "invalid_session");
    const { method } = request;
    if (method !== "GET" && Date.now() - session.authAt >= STEP_UP_MS) return refuse(401, "step_up_required");
    const body: unknown = method === "GET" ? null : await request.json().catch(() => null);
    const input = typeof body === "object" && body !== null ? (body as Record<string, unknown>) : {};
    return handle({ env, issuer, storage: owner.storage, method, input });
  };
}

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

/** The checked request to add a connection, or the refusal to send. Nothing is sent or saved. */
function connectionRequest({ env, issuer, storage: { sql }, input }: Context) {
  const { label, auth, apiKey } = input;
  if (!isName(label)) return refuse(400, "invalid_label");
  if (connectionId(sql, label) !== null) return refuse(409, "label_exists");
  const url = upstreamUrl(input.url, issuer);
  if (url === null) return refuse(400, "invalid_url");
  // OAuth upstream sign-in is plan step 8.
  if (auth !== "api_key" && auth !== "none") return refuse(400, "unsupported_auth");
  let key: string | null = null;
  if (auth === "api_key") {
    if (typeof apiKey !== "string" || !API_KEY.test(apiKey)) return refuse(400, "invalid_api_key");
    if (!hasKek(env, CURRENT_KEK_ID)) return refuse(503, "kek_missing", { kekId: CURRENT_KEK_ID });
    key = apiKey;
  }
  const named: unknown = input.profiles ?? [];
  if (!Array.isArray(named)) return refuse(404, "unknown_profile");
  const names = [...new Set<unknown>(named.length ? named : ["default"])];
  const profileIds: string[] = [];
  for (const name of names) {
    const id = typeof name === "string" ? profileId(sql, name) : null;
    if (id === null) return refuse(404, "unknown_profile");
    profileIds.push(id);
  }
  return { label, url, auth: auth as AuthKind, key, profileNames: names as string[], profileIds };
}

const connections = admin(async (context) => {
  const { env, storage, method } = context;
  if (method === "GET") return reply({ connections: listConnections(storage.sql, env) });
  const wanted = connectionRequest(context);
  if (wanted instanceof Response) return wanted;
  const { label, url, auth, key, profileNames, profileIds } = wanted;
  const id = crypto.randomUUID().replaceAll("-", "");
  const apiKey = key === null ? null : await sealCredential(env, id, "api_key", key);
  if (!saveConnection(storage, { id, label, url, auth, apiKey, profileIds })) return refuse(409, "label_exists");
  return reply({ label, profiles: profileNames }, 201);
});

/** What the owner confirms: the upstream's tools, and who else is in the profiles it would join. */
const preview = admin(async (context) => {
  const wanted = connectionRequest(context);
  if (wanted instanceof Response) return wanted;
  const { url, key, profileNames } = wanted;
  let tools;
  try {
    tools = await discoverTools(url, key);
  } catch (error) {
    // The upstream's own message may repeat the key: only the class of the failure is passed on.
    logError(error, { route: "/admin/connections/preview" });
    return refuse(502, "upstream_failed", error instanceof EgressError ? { reason: error.code } : {});
  }
  return reply({
    tools: redact(tools, key === null ? [] : [key]),
    profiles: profileNames.map((name) => findProfile(context.storage.sql, name)),
  });
});

export const adminHandlers = {
  "/admin/profiles": profiles,
  "/admin/profiles/add": membership("add"),
  "/admin/profiles/remove": membership("remove"),
  "/admin/connections": connections,
  "/admin/connections/preview": preview,
};
