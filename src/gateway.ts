import { OAuthProvider } from "@cloudflare/workers-oauth-provider";
import { DurableObject } from "cloudflare:workers";
import { isOwnHostAndOrigin, parseIssuer } from "./admission";
import { migrate } from "./db/migrate";
import { SqliteKV } from "./db/oauth-kv";
import type { Env } from "./env";
import { serverError, withErrorBoundary } from "./log/boundary";
import { providerOptions } from "./oauth/provider";
import { SetupLimiter } from "./passkeys/limit";
import { findRoute } from "./routes";

/** The one object, named `owner`, that holds all of yugate's state (ADR-0001). */
export class Gateway extends DurableObject<Env> {
  /** Requests that woke this instance; in memory, read by tests. */
  requestCount = 0;
  private provider?: OAuthProvider<Env>;
  /** In memory only: a refused setup try never writes to storage (ADR-0010). */
  private readonly setupLimiter = new SetupLimiter();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    migrate(ctx.storage);
  }

  override fetch(request: Request): Promise<Response> {
    this.requestCount++;
    const route = findRoute(new URL(request.url).pathname)?.path;
    return withErrorBoundary(request, route, async () => {
      const issuer = parseIssuer(this.env.YUGATE_ISSUER);
      if (!issuer) return serverError();
      if (!isOwnHostAndOrigin(request, issuer)) return new Response(null, { status: 403 });
      this.provider ??= new OAuthProvider<Env>(providerOptions(issuer.origin));
      const env = {
        ...this.env,
        OAUTH_KV: new SqliteKV(this.ctx.storage.sql),
        OWNER: { storage: this.ctx.storage, setupLimiter: this.setupLimiter },
      };
      // A fresh context per request: the library sets `props` and `auth` on it.
      const context = {
        waitUntil: (promise: Promise<unknown>) => this.ctx.waitUntil(promise),
        passThroughOnException: () => {},
        props: {},
      } as unknown as ExecutionContext;
      return this.provider.fetch(request, env, context);
    });
  }
}
