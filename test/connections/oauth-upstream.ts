/**
 * A fake OAuth-protected upstream for the object-level tests of plan step 8: its own authorization
 * server (metadata, registration, token endpoint with strictly single-use refresh tokens), and an
 * MCP endpoint that accepts only its live access tokens. Every request is recorded.
 */
import { FakeUpstream } from "../mcp/upstream";

type Status = "active" | "used" | "revoked" | "expired";
interface TokenRecord {
  type: "access_token" | "refresh_token";
  account: string;
  family: string;
  status: Status;
  expiresAt: number;
}
export interface Recorded {
  method: string;
  path: string;
  grantType?: string;
  authorization: string | null;
  body: string;
}

const s256 = async (value: string) =>
  btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)))))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
const random = () => crypto.randomUUID().replaceAll("-", "");
const oauthError = (error: string, status = 400) => Response.json({ error }, { status });

export class FakeOAuth {
  issAdvertised = true;
  iss: "correct" | "omit" | "wrong" = "correct";
  dcr = true;
  cimd = false;
  accessTtlMs = 3_600_000;
  /** Answer the PRM and AS metadata documents with a 404 (an upstream that has no OAuth at all). */
  noMetadata = false;
  /** Answer the token endpoint with a 307 to this URL, as a hostile or broken upstream would. */
  tokenRedirect: string | null = null;
  readonly clients = new Map<string, { secret?: string; redirectUris: string[]; method: string }>();
  readonly codes = new Map<string, { account: string; clientId: string; redirectUri: string; challenge: string }>();
  readonly tokens = new Map<string, TokenRecord>();
  readonly requests: Recorded[] = [];
  refreshes = 0;
  refreshReuse = 0;
  /** Holds every refresh answer until released. */
  private hold: { reached: () => void; open: Promise<void> } | null = null;
  readonly mcp: FakeUpstream;
  private serial = 0;

  constructor(readonly origin = "https://oauthfix.test") {
    this.mcp = new FakeUpstream("unused");
    this.mcp.accepts = (authorization) => this.live(authorization) !== null;
  }

  get resource() {
    return `${this.origin}/mcp`;
  }

  private live(authorization: string | null): TokenRecord | null {
    const token = /^Bearer (.+)$/.exec(authorization ?? "")?.[1] ?? "";
    const record = this.tokens.get(token);
    return record?.type === "access_token" && record.status === "active" && record.expiresAt > Date.now() ? record : null;
  }

  /** Requests of a kind, e.g. every `authorization_code` token request. */
  tokenRequests(grantType?: string) {
    return this.requests.filter((r) => r.path === "/token" && (grantType === undefined || r.grantType === grantType));
  }

  /** Holds the next refresh answers until `release()`; `reached` settles when one arrived. */
  holdRefresh() {
    let reach = () => {};
    let release = () => {};
    const reached = new Promise<void>((resolve) => (reach = resolve));
    const open = new Promise<void>((resolve) => (release = resolve));
    this.hold = { reached: reach, open };
    return { reached, release: () => release() };
  }

  /** Ends every live token of an account, or all of them. */
  end(status: Status, select: (r: TokenRecord) => boolean = () => true) {
    for (const record of this.tokens.values()) if (record.status === "active" && select(record)) record.status = status;
  }

  /** The newest live access token of an account. */
  accessTokenOf(account: string): string {
    const found = [...this.tokens].filter(([, r]) => r.type === "access_token" && r.account === account && r.status === "active");
    return (found.at(-1) as [string, TokenRecord])[0];
  }

  private metadata() {
    return {
      issuer: this.origin,
      authorization_endpoint: `${this.origin}/authorize`,
      token_endpoint: `${this.origin}/token`,
      ...(this.dcr ? { registration_endpoint: `${this.origin}/register` } : {}),
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_basic", "client_secret_post"],
      ...(this.issAdvertised ? { authorization_response_iss_parameter_supported: true } : {}),
      ...(this.cimd ? { client_id_metadata_document_supported: true } : {}),
    };
  }

  /**
   * What the browser's authorization request gets: the callback URL the upstream sends it back to,
   * as the account `account` approved it. Throws for a request the upstream would refuse.
   */
  async authorize(authorizationUrl: string | URL, account: string): Promise<URL> {
    const url = new URL(authorizationUrl);
    const p = url.searchParams;
    const client = this.clients.get(p.get("client_id") ?? "");
    const redirectUri = p.get("redirect_uri") ?? "";
    if (url.origin !== this.origin || url.pathname !== "/authorize") throw new Error(`not this upstream's authorize endpoint: ${url.origin}${url.pathname}`);
    const prefix = this.preRegisteredPrefix.get(p.get("client_id") ?? "");
    const allowed = prefix !== undefined ? redirectUri.startsWith(prefix) : client?.redirectUris.includes(redirectUri);
    if (!client || !allowed) throw new Error(`unknown client or redirect_uri ${redirectUri}`);
    if (p.get("response_type") !== "code" || p.get("code_challenge_method") !== "S256" || !p.get("code_challenge")) throw new Error("PKCE S256 and code required");
    if (p.has("resource") && p.get("resource") !== this.resource) throw new Error("wrong resource");
    const code = random();
    this.codes.set(code, { account, clientId: client ? (p.get("client_id") as string) : "", redirectUri, challenge: p.get("code_challenge") as string });
    const back = new URL(redirectUri);
    back.searchParams.set("code", code);
    if (p.has("state")) back.searchParams.set("state", p.get("state") as string);
    if (this.iss !== "omit") back.searchParams.set("iss", this.iss === "wrong" ? "https://elsewhere.test" : this.origin);
    return back;
  }

  private issue(account: string, family: string) {
    const make = (type: TokenRecord["type"], prefix: string, ttl: number) => {
      const token = `${prefix}-canary-${account}~${++this.serial}-${random()}`;
      this.tokens.set(token, { type, account, family, status: "active", expiresAt: Date.now() + ttl });
      return token;
    };
    return Response.json({
      access_token: make("access_token", "at", this.accessTtlMs),
      refresh_token: make("refresh_token", "rt", 86_400_000),
      token_type: "Bearer",
      expires_in: Math.floor(this.accessTtlMs / 1000),
      scope: "mcp",
    });
  }

  private authenticate(request: Request, form: URLSearchParams) {
    let id = form.get("client_id") ?? "";
    let secret = form.get("client_secret");
    const basic = /^Basic (.+)$/i.exec(request.headers.get("Authorization") ?? "")?.[1];
    if (basic) {
      const decoded = atob(basic);
      id = decodeURIComponent(decoded.slice(0, decoded.indexOf(":")));
      secret = decodeURIComponent(decoded.slice(decoded.indexOf(":") + 1));
    }
    const client = this.clients.get(id);
    if (!client || (client.secret !== undefined && client.secret !== secret)) return null;
    return { id, client };
  }

  private async token(request: Request, form: URLSearchParams): Promise<Response> {
    const who = this.authenticate(request, form);
    if (!who) return oauthError("invalid_client", 401);
    if (form.has("resource") && form.get("resource") !== this.resource) return oauthError("invalid_target");
    if (form.get("grant_type") === "authorization_code") {
      const grant = this.codes.get(form.get("code") ?? "");
      this.codes.delete(form.get("code") ?? "");
      if (!grant || grant.clientId !== who.id || grant.redirectUri !== form.get("redirect_uri") || grant.challenge !== (await s256(form.get("code_verifier") ?? ""))) {
        return oauthError("invalid_grant");
      }
      return this.issue(grant.account, random());
    }
    if (form.get("grant_type") === "refresh_token") {
      this.refreshes++;
      const hold = this.hold;
      if (hold) {
        hold.reached();
        await hold.open;
      }
      const record = this.tokens.get(form.get("refresh_token") ?? "");
      if (!record || record.type !== "refresh_token") return oauthError("invalid_grant");
      if (record.status === "used") {
        this.refreshReuse++;
        this.end("revoked", (t) => t.family === record.family);
        return oauthError("invalid_grant");
      }
      if (record.status !== "active") return oauthError("invalid_grant");
      record.status = "used";
      return this.issue(record.account, record.family);
    }
    return oauthError("unsupported_grant_type");
  }

  fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    const body = request.method === "POST" && url.pathname !== "/mcp" ? await request.clone().text() : "";
    const form = new URLSearchParams(body);
    this.requests.push({
      method: request.method, path: url.pathname, grantType: form.get("grant_type") ?? undefined,
      authorization: request.headers.get("Authorization"), body,
    });
    const route = `${request.method} ${url.pathname}`;
    if (route === "GET /.well-known/oauth-protected-resource/mcp") {
      if (this.noMetadata) return new Response(null, { status: 404 });
      return Response.json({ resource: this.resource, authorization_servers: [this.origin], scopes_supported: ["mcp"] });
    }
    if (route === "GET /.well-known/oauth-authorization-server") {
      return this.noMetadata ? new Response(null, { status: 404 }) : Response.json(this.metadata());
    }
    if (route === "POST /register" && this.dcr) {
      const wanted = JSON.parse(body) as { redirect_uris: string[]; token_endpoint_auth_method?: string };
      const method = wanted.token_endpoint_auth_method ?? "client_secret_basic";
      const id = `dcr-${random()}`;
      const secret = method === "none" ? undefined : `dcr-secret-${random()}`;
      this.clients.set(id, { secret, redirectUris: wanted.redirect_uris, method });
      return Response.json({ ...wanted, client_id: id, token_endpoint_auth_method: method, ...(secret ? { client_secret: secret } : {}) }, { status: 201 });
    }
    if (route === "POST /token" && this.tokenRedirect) return new Response(null, { status: 307, headers: { Location: this.tokenRedirect } });
    if (route === "POST /token") return this.token(request, form);
    if (url.pathname === "/mcp") {
      const live = this.live(request.headers.get("Authorization"));
      if (!live) {
        return new Response(null, {
          status: 401,
          headers: { "WWW-Authenticate": `Bearer resource_metadata="${this.origin}/.well-known/oauth-protected-resource/mcp"` },
        });
      }
      this.mcp.account = live.account;
      return this.mcp.fetch(request);
    }
    return new Response(null, { status: 404 });
  };

  /** A client registered ahead of time, as an owner would at the upstream (a GitHub OAuth App). */
  preRegister(clientId: string, secret: string | undefined, redirectPrefix: string) {
    this.clients.set(clientId, { secret, redirectUris: [], method: secret ? "client_secret_basic" : "none" });
    this.preRegisteredPrefix.set(clientId, redirectPrefix);
  }
  readonly preRegisteredPrefix = new Map<string, string>();
}
