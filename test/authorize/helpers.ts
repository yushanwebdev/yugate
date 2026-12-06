// An owner with a software passkey (ES256, WebCrypto) and a browser session, driving the object.
import { env } from "cloudflare:workers";
import type { Gateway } from "../../src/gateway";
import { createSession, SESSION_COOKIE } from "../../src/passkeys/session";
import { insertPasskey } from "../../src/passkeys/store";
import { ISSUER, inGateway } from "../helpers";

export const REDIRECT = "http://127.0.0.1:9999/callback";
export const VERIFIER = "v".repeat(64);

const utf8 = (text: string) => new Uint8Array(new TextEncoder().encode(text));
export const base64url = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const sha256 = async (bytes: Uint8Array<ArrayBuffer>) => new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
export const challengeOf = async (verifier: string) => base64url(await sha256(utf8(verifier)));

/** WebCrypto signs as r||s; WebAuthn carries ECDSA signatures in DER. */
function der(raw: Uint8Array): Uint8Array<ArrayBuffer> {
  const integer = (bytes: Uint8Array) => {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) start++;
    const body = [...bytes.subarray(start)];
    if ((body[0] as number) & 0x80) body.unshift(0);
    return [2, body.length, ...body];
  };
  const both = [...integer(raw.subarray(0, 32)), ...integer(raw.subarray(32))];
  return new Uint8Array([0x30, both.length, ...both]);
}

export interface Authenticator {
  id: string;
  publicKey: Uint8Array<ArrayBuffer>;
  /** The answer to `navigator.credentials.get` for this challenge. */
  assert(challenge: string): Promise<Record<string, unknown>>;
}

export async function authenticator(): Promise<Authenticator> {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"])) as CryptoKeyPair;
  const point = new Uint8Array((await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer);
  const publicKey = new Uint8Array([
    0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32, ...point.subarray(1, 33), 0x22, 0x58, 32, ...point.subarray(33),
  ]);
  const id = base64url(crypto.getRandomValues(new Uint8Array(16)));
  return {
    id,
    publicKey,
    async assert(challenge) {
      const clientData = utf8(JSON.stringify({ type: "webauthn.get", challenge, origin: ISSUER }));
      // Flags: user present and user verified.
      const authData = new Uint8Array([...(await sha256(utf8("gate.test"))), 0x05, 0, 0, 0, 0]);
      const signed = new Uint8Array([...authData, ...(await sha256(clientData))]);
      const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, signed);
      return {
        id,
        rawId: id,
        type: "public-key",
        clientExtensionResults: {},
        response: {
          clientDataJSON: base64url(clientData),
          authenticatorData: base64url(authData),
          signature: base64url(der(new Uint8Array(signature))),
        },
      };
    },
  };
}

export interface Owner {
  instance: Gateway;
  state: DurableObjectState;
  key: Authenticator;
  session: string;
  /** The browser's cookies: the session, plus consent binding cookies as they arrive. */
  cookies: Map<string, string>;
  get(path: string, init?: { cookies?: boolean; headers?: Record<string, string> }): Promise<Response>;
  post(path: string, body: unknown, headers?: Record<string, string>): Promise<Response>;
  /** Registers a client by Dynamic Client Registration. */
  register(name?: string, redirectUris?: string[]): Promise<string>;
}

const jar = (cookies: Map<string, string>) => [...cookies].map(([k, v]) => `${k}=${v}`).join("; ");

function remember(cookies: Map<string, string>, response: Response) {
  for (const line of response.headers.getSetCookie()) {
    const [pair = ""] = line.split(";");
    const [name = "", ...value] = pair.split("=");
    if (value.join("=")) cookies.set(name, value.join("="));
    else cookies.delete(name);
  }
}

export function asOwner<T>(fn: (owner: Owner) => Promise<T>): Promise<T> {
  void env;
  return inGateway(crypto.randomUUID(), async (instance, state) => {
    const key = await authenticator();
    insertPasskey(state.storage.sql, {
      id: key.id, publicKey: key.publicKey, counter: 0, transports: [], backedUp: false,
    });
    const session = await createSession(state.storage.sql);
    const cookies = new Map([[SESSION_COOKIE, session]]);
    const send = async (path: string, init: RequestInit) => {
      const response = await instance.fetch(new Request(ISSUER + path, { redirect: "manual", ...init }));
      remember(cookies, response);
      return response;
    };
    return fn({
      instance, state, key, session, cookies,
      get: (path, init = {}) =>
        send(path, { headers: { ...(init.cookies === false ? {} : { Cookie: jar(cookies) }), ...init.headers } }),
      post: (path, body, headers = {}) =>
        send(path, {
          method: "POST",
          headers: { Origin: ISSUER, "Content-Type": "application/json", Cookie: jar(cookies), ...headers },
          body: JSON.stringify(body),
        }),
      async register(name = "Test harness", redirectUris = [REDIRECT]) {
        const response = await send("/register", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ client_name: name, redirect_uris: redirectUris, token_endpoint_auth_method: "none" }),
        });
        if (response.status !== 201) throw new Error(`register: ${response.status}`);
        return (await response.json<{ client_id: string }>()).client_id;
      },
    });
  });
}

export async function authorizePath(clientId: string, extra: Record<string, string> = {}): Promise<string> {
  return `/authorize?${new URLSearchParams({
    response_type: "code", client_id: clientId, redirect_uri: REDIRECT, scope: "mcp", state: "st",
    code_challenge: await challengeOf(VERIFIER), code_challenge_method: "S256", resource: `${ISSUER}/mcp`, ...extra,
  })}`;
}

export interface Consent {
  handle: string;
  html: string;
  response: Response;
}

export async function openConsent(owner: Owner, clientId: string, extra: Record<string, string> = {}): Promise<Consent> {
  const response = await owner.get(await authorizePath(clientId, extra));
  const html = await response.text();
  const handle = /data-handle="([^"]+)"/.exec(html)?.[1];
  if (response.status !== 200 || !handle) throw new Error(`consent page: ${response.status} ${html}`);
  return { handle, html, response };
}

export interface Choice {
  handle: string;
  profile?: string;
  revoke?: string[];
}

export async function challengeFor(owner: Owner, { handle, profile = "default", revoke = [] }: Choice): Promise<string> {
  const response = await owner.post("/authorize/challenge", { handle, profile, revoke });
  if (response.status !== 200) throw new Error(`challenge: ${response.status} ${await response.text()}`);
  return (await response.json<{ challenge: string }>()).challenge;
}

/** Posts an approval; the assertion is over `signed` (default: a challenge for the same choice). */
export async function approve(owner: Owner, choice: Choice, signed?: string, headers: Record<string, string> = {}) {
  const { handle, profile = "default", revoke = [] } = choice;
  const challenge = signed ?? (await challengeFor(owner, choice));
  return owner.post("/authorize/approve", { handle, profile, revoke, response: await owner.key.assert(challenge) }, headers);
}

export interface Tokens { access_token: string; refresh_token: string; scope: string }

export async function redeem(owner: Owner, clientId: string, redirectTo: string): Promise<Tokens> {
  const code = new URL(redirectTo).searchParams.get("code") as string;
  const response = await owner.instance.fetch(
    new Request(`${ISSUER}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code", code, client_id: clientId, redirect_uri: REDIRECT, code_verifier: VERIFIER,
      }).toString(),
    }),
  );
  if (response.status !== 200) throw new Error(`token: ${response.status} ${await response.text()}`);
  return response.json<Tokens>();
}

/** 401 for a token the library or the gateway refuses; 200 for one the gateway core serves (a `ping`). */
export const mcpStatus = async (owner: Owner, token: string) =>
  (await owner.instance.fetch(
    new Request(`${ISSUER}/mcp`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    }),
  )).status;

export function rows<T extends Record<string, SqlStorageValue>>(owner: Owner, query: string, ...args: unknown[]): T[] {
  return owner.state.storage.sql.exec<T>(query, ...args).toArray();
}

/** Adds profiles, with readable ids, beside the `default` the migration creates. */
export function seedProfiles(owner: Owner, names: string[]) {
  for (const name of names) {
    owner.state.storage.sql.exec("INSERT INTO profiles (id, name) VALUES (?, ?)", `id-${name}`, name);
  }
}
