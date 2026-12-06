import { getOAuthApi, OAuthProvider, type OAuthHelpers } from "@cloudflare/workers-oauth-provider";
import { DurableObject } from "cloudflare:workers";
import { isOwnHostAndOrigin, parseIssuer } from "./admission";
import { admitRegistration } from "./authorize/register";
import { AuthorizeState } from "./authorize/state";
import { migrate } from "./db/migrate";
import { SqliteKV } from "./db/oauth-kv";
import type { Env } from "./env";
import { runAlarm, scheduleAlarm } from "./grants/alarm";
import { logError } from "./log/logger";
import { serverError, withErrorBoundary } from "./log/boundary";
import { providerOptions } from "./oauth/provider";
import { SetupLimiter } from "./passkeys/limit";
import { McpState } from "./mcp/state";
import { findRoute } from "./routes";
import { handleToken } from "./token/handler";
import { TokenState } from "./token/state";

/** The one object, named `owner`, that holds all of yugate's state (ADR-0001). */
export class Gateway extends DurableObject<Env> {
  /** Requests that woke this instance; in memory, read by tests. */
  requestCount = 0;
  private provider?: OAuthProvider<Env>;
  /** In memory only: a refused setup try never writes to storage (ADR-0010). */
  private readonly setupLimiter = new SetupLimiter();
  private readonly authorize = new AuthorizeState();
  private readonly tokens = new TokenState();
  /** In-memory state of `/mcp`; tests replace its parts. */
  readonly mcp = new McpState();
  private api?: OAuthHelpers;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    migrate(ctx.storage);
    this.mcp.storage = ctx.storage;
    // After an eviction the alarm may be gone: arm it again if there is work.
    void ctx.blockConcurrencyWhile(() => scheduleAlarm(ctx.storage));
  }

  /** The library's own helpers over this object's storage: revoking a grant, among others. */
  oauthApi(): OAuthHelpers {
    const issuer = parseIssuer(this.env.YUGATE_ISSUER);
    if (!issuer) throw new Error("issuer not configured");
    const env = { ...this.env, OAUTH_KV: new SqliteKV(this.ctx.storage.sql) } as unknown as Env;
    this.api ??= getOAuthApi(providerOptions(issuer.origin), env);
    return this.api;
  }

  /** Retries revocation cleanups, ends old grants, purges unapproved clients (001 plan step 6). */
  override async alarm(): Promise<void> {
    try {
      await runAlarm(this.ctx.storage, this.oauthApi());
    } catch (error) {
      logError(error, { code: "alarm_failed" });
      throw error;
    }
  }

  override fetch(request: Request): Promise<Response> {
    this.requestCount++;
    const found = findRoute(new URL(request.url).pathname);
    const route = found?.path;
    return withErrorBoundary(request, route, async () => {
      const issuer = parseIssuer(this.env.YUGATE_ISSUER);
      if (!issuer) return serverError();
      if (!isOwnHostAndOrigin(request, issuer)) return new Response(null, { status: 403 });
      // In-memory buckets: a refused request writes nothing (ADR-0010).
      if (found?.rateLimit) {
        const wait = this.mcp.rate[found.rateLimit].take(`${found.path}|${request.headers.get("CF-Connecting-IP") ?? "unknown"}`);
        if (wait) return new Response(null, { status: 429, headers: { "Retry-After": String(wait), "Cache-Control": "no-store" } });
      }
      if (route === "/register" && request.method === "POST") {
        const refused = admitRegistration(request, this.ctx.storage.sql, this.authorize.registrations);
        if (refused) return refused;
      }
      const provider = (this.provider ??= new OAuthProvider<Env>(providerOptions(issuer.origin)));
      const env = {
        ...this.env,
        OAUTH_KV: new SqliteKV(this.ctx.storage.sql),
        OWNER: { storage: this.ctx.storage, setupLimiter: this.setupLimiter, authorize: this.authorize, tokens: this.tokens, mcp: this.mcp },
      };
      // A fresh context per request: the library sets `props` and `auth` on it.
      const context = {
        waitUntil: (promise: Promise<unknown>) => this.ctx.waitUntil(promise),
        passThroughOnException: () => {},
        props: {},
      } as unknown as ExecutionContext;
      if (route === "/token" && request.method === "POST") {
        return handleToken(request, {
          storage: this.ctx.storage,
          oauth: this.oauthApi(),
          state: this.tokens,
          forward: (forwarded) => provider.fetch(forwarded, env, context),
        });
      }
      const response = await provider.fetch(request, env, context);
      // A registered client is purged a day later unless a grant refers to it.
      if (route === "/register" && response.status === 201) await scheduleAlarm(this.ctx.storage);
      return response;
    });
  }
}
