// The OAuth-protected upstream, its own authorization server, with accounts `work` and `personal`.
// Every token of an account contains that account's canary. Tools say who the call was made as.
/* global Response */
import { Buffer } from "node:buffer";
import { createHash, randomBytes } from "node:crypto";
import { URL, URLSearchParams } from "node:url";
import { mcpHandler, steppedProgress, structured, tool } from "./lib/mcp.mjs";
import { empty, json, startFixture } from "./lib/server.mjs";

export const ISSUER = "https://oauthfix.test";
const RESOURCE = `${ISSUER}/mcp`;
const PRM_URL = `${ISSUER}/.well-known/oauth-protected-resource/mcp`;

const defaults = () => ({
  autoApprove: null, // "work" | "personal": /authorize redirects at once, with no page
  issAdvertised: true,
  iss: "correct", // "omit" | "wrong"
  dcr: true,
  accessTtl: 3600, // seconds, enforced
});

const random = () => randomBytes(12).toString("hex");
const s256 = (value) => createHash("sha256").update(value).digest("base64url");
const escape = (value) => value.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const oauthError = (error, description, status = 400) => json({ error, error_description: description }, status);

export function startOauthfix({ canaries, ...options }) {
  const accounts = { work: canaries.workAccount, personal: canaries.personalAccount };
  const preRegistered = { ...canaries.preRegisteredClient, preRegistered: true };
  let config, clients, codes, tokens, refreshes, refreshReuse, serial, gates;
  const reset = () => {
    config = defaults();
    clients = new Map([[preRegistered.client_id, preRegistered]]);
    codes = new Map();
    tokens = new Map();
    refreshes = refreshReuse = serial = 0;
  };
  reset();

  const metadata = () => ({
    issuer: ISSUER,
    authorization_endpoint: `${ISSUER}/authorize`,
    token_endpoint: `${ISSUER}/token`,
    revocation_endpoint: `${ISSUER}/revoke`,
    ...(config.dcr ? { registration_endpoint: `${ISSUER}/register` } : {}),
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none", "client_secret_basic", "client_secret_post"],
    ...(config.issAdvertised ? { authorization_response_iss_parameter_supported: true } : {}),
  });

  /** A registered client takes its exact URIs; the pre-registered one any per-connection callback. */
  function redirectAllowed(client, redirectUri) {
    if (!client.preRegistered) return client.redirect_uris.includes(redirectUri);
    if (!URL.canParse(redirectUri)) return false;
    const url = new URL(redirectUri);
    const secure = url.protocol === "https:" || ["127.0.0.1", "localhost"].includes(url.hostname);
    return secure && url.pathname.startsWith("/connections/callback");
  }

  function authorize(params) {
    const client = clients.get(params.get("client_id"));
    const redirectUri = params.get("redirect_uri") ?? "";
    if (!client || !redirectAllowed(client, redirectUri)) return oauthError("invalid_request", "client or redirect_uri");
    if (params.get("response_type") !== "code") return oauthError("unsupported_response_type", "code only");
    if (params.get("code_challenge_method") !== "S256" || !params.get("code_challenge")) {
      return oauthError("invalid_request", "PKCE S256 required");
    }
    if (params.has("resource") && params.get("resource") !== RESOURCE) return oauthError("invalid_target", "resource");

    const account = params.get("account") ?? config.autoApprove;
    if (!account) {
      const hidden = [...params].map(([k, v]) => `<input type="hidden" name="${escape(k)}" value="${escape(v)}">`).join("");
      const buttons = Object.keys(accounts)
        .map((a) => `<button name="account" value="${a}">Sign in as ${a}</button>`)
        .join("");
      return new Response(`<!doctype html><title>oauthfix</title><form method="post" action="/authorize">${hidden}${buttons}</form>`, {
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    }
    if (!accounts[account]) return oauthError("access_denied", "no such account");
    const code = random();
    codes.set(code, { account, clientId: client.client_id, redirectUri, challenge: params.get("code_challenge") });
    const back = new URL(redirectUri);
    back.searchParams.set("code", code);
    if (params.has("state")) back.searchParams.set("state", params.get("state"));
    if (config.iss !== "omit") back.searchParams.set("iss", config.iss === "wrong" ? "https://elsewhere.test" : ISSUER);
    return empty(302, { Location: back.href });
  }

  function authenticate(request, form) {
    let id = form.get("client_id");
    let secrets = [form.get("client_secret")];
    const basic = /^Basic (.+)$/i.exec(request.headers.get("authorization") ?? "")?.[1];
    if (basic) {
      const decoded = Buffer.from(basic, "base64").toString("utf8");
      const colon = decoded.indexOf(":");
      id = decoded.slice(0, colon);
      const secret = decoded.slice(colon + 1);
      // RFC 6749 §2.3.1 form-encodes both parts; the SDK client sends them as they are. Take either.
      secrets = [secret, new URLSearchParams(`s=${secret}`).get("s")];
    }
    const client = clients.get(id);
    if (!client || (client.client_secret && !secrets.includes(client.client_secret))) return undefined;
    return client;
  }

  function issue(account, clientId, family) {
    const make = (type, prefix, ttl) => {
      const token = `${prefix}-${accounts[account]}~${++serial}`;
      tokens.set(token, { type, account, clientId, family, status: "active", expiresAt: Date.now() + ttl * 1000 });
      return token;
    };
    return json(
      {
        access_token: make("access_token", "at", config.accessTtl),
        refresh_token: make("refresh_token", "rt", 86400),
        token_type: "Bearer",
        expires_in: config.accessTtl,
        scope: "mcp",
      },
      200,
      { "Cache-Control": "no-store" },
    );
  }

  const end = (select, status) => {
    for (const record of tokens.values()) if (record.status === "active" && select(record)) record.status = status;
  };

  function token(request, form) {
    const client = authenticate(request, form);
    if (!client) return oauthError("invalid_client", "client authentication failed", 401);
    if (form.has("resource") && form.get("resource") !== RESOURCE) return oauthError("invalid_target", "resource");
    if (form.get("grant_type") === "authorization_code") {
      const grant = codes.get(form.get("code"));
      codes.delete(form.get("code"));
      if (
        !grant ||
        grant.clientId !== client.client_id ||
        grant.redirectUri !== form.get("redirect_uri") ||
        grant.challenge !== s256(form.get("code_verifier") ?? "")
      ) {
        return oauthError("invalid_grant", "code, redirect_uri or verifier");
      }
      return issue(grant.account, client.client_id, random());
    }
    if (form.get("grant_type") === "refresh_token") {
      refreshes++;
      const record = tokens.get(form.get("refresh_token"));
      if (!record || record.type !== "refresh_token" || record.clientId !== client.client_id) {
        return oauthError("invalid_grant", "unknown refresh token");
      }
      if (record.status === "used") {
        // Strictly single use: a second presentation ends everything issued from that sign-in.
        refreshReuse++;
        end((t) => t.family === record.family, "revoked");
        return oauthError("invalid_grant", "refresh token already used");
      }
      if (record.status !== "active") return oauthError("invalid_grant", `refresh token ${record.status}`);
      record.status = "used";
      return issue(record.account, client.client_id, record.family);
    }
    return oauthError("unsupported_grant_type", "authorization_code or refresh_token");
  }

  function register(body) {
    let wanted;
    try {
      wanted = JSON.parse(body);
    } catch {
      return oauthError("invalid_client_metadata", "not JSON");
    }
    if (!Array.isArray(wanted.redirect_uris) || wanted.redirect_uris.length === 0) {
      return oauthError("invalid_redirect_uri", "redirect_uris required");
    }
    const method = wanted.token_endpoint_auth_method ?? "client_secret_basic";
    const client = {
      ...wanted,
      client_id: `dcr-${random()}`,
      token_endpoint_auth_method: method,
      ...(method === "none" ? {} : { client_secret: `dcr-secret-${random()}`, client_secret_expires_at: 0 }),
    };
    clients.set(client.client_id, client);
    return json(client, 201);
  }

  const mcp = mcpHandler({
    name: "oauthfix",
    list: () => ({
      tools: [
        tool("whoami", "Returns the account this call was made as"),
        tool("count", "Sends progress, then answers", {
          steps: { type: "number" },
          delayMs: { type: "number" },
          barrier: { type: "string" },
        }),
      ],
    }),
    async call(name, args, ctx, authInfo) {
      const { account } = authInfo.extra;
      if (name === "count") await steppedProgress(ctx, account, args, gates);
      return structured({ account });
    },
  });

  async function handle(request, context) {
    gates = context.gates;
    const { pathname, searchParams } = context.url;
    const route = `${request.method} ${pathname}`;
    if (route === "GET /.well-known/oauth-protected-resource" || route === "GET /.well-known/oauth-protected-resource/mcp") {
      return json({ resource: RESOURCE, authorization_servers: [ISSUER], scopes_supported: ["mcp"], bearer_methods_supported: ["header"] });
    }
    if (route === "GET /.well-known/oauth-authorization-server") return json(metadata());
    if (route === "GET /authorize") return authorize(searchParams);
    if (route === "POST /authorize") return authorize(new URLSearchParams(context.entry.body));
    if (route === "POST /token") return token(request, new URLSearchParams(context.entry.body));
    if (route === "POST /register" && config.dcr) return register(context.entry.body);
    if (route === "POST /revoke") {
      const form = new URLSearchParams(context.entry.body);
      const client = authenticate(request, form);
      if (!client) return oauthError("invalid_client", "client authentication failed", 401);
      const record = tokens.get(form.get("token"));
      if (record?.clientId === client.client_id) {
        end((t) => (record.type === "refresh_token" ? t.family === record.family : t === record), "revoked");
      }
      return empty(200);
    }
    if (pathname === "/mcp") {
      const bearer = /^Bearer (.+)$/i.exec(request.headers.get("authorization") ?? "")?.[1];
      const record = tokens.get(bearer);
      if (!record || record.type !== "access_token" || record.status !== "active" || record.expiresAt <= Date.now()) {
        const error = bearer ? 'error="invalid_token", ' : "";
        return empty(401, { "WWW-Authenticate": `Bearer ${error}resource_metadata="${PRM_URL}", scope="mcp"` });
      }
      return mcp.fetch(request, { authInfo: { token: bearer, clientId: record.clientId, scopes: ["mcp"], extra: { account: record.account } } });
    }
    return empty(404);
  }

  function control(request, url, body) {
    const route = `${request.method} ${url.pathname}`;
    const ofAccount = (t) => !body.account || t.account === body.account;
    if (route === "POST /config") return json((config = { ...config, ...body }));
    if (route === "GET /state") {
      return json({
        accounts: Object.keys(accounts),
        clients: [...clients.values()],
        tokens: [...tokens].map(([value, record]) => ({ token: value, ...record })),
        refreshes,
        refreshReuse,
      });
    }
    if (route === "POST /expire-access-tokens") {
      end((t) => t.type === "access_token" && ofAccount(t), "expired");
      return empty(204);
    }
    if (route === "POST /revoke-tokens") {
      end(ofAccount, "revoked");
      return empty(204);
    }
  }

  return startFixture({ ...options, name: "oauthfix", handle, control, onReset: reset });
}
