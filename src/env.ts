import type { OAuthHelpers } from "@cloudflare/workers-oauth-provider";
import type { AuthorizeState } from "./authorize/state";
import type { Gateway } from "./gateway";
import type { McpState } from "./mcp/state";
import type { SetupLimiter } from "./passkeys/limit";
import type { TokenState } from "./token/state";

export interface Env {
  GATEWAY: DurableObjectNamespace<Gateway>;
  /** The gateway's public origin, e.g. https://gate.example.com. */
  YUGATE_ISSUER?: string;
  /** Local runs only, with a loopback issuer (src/egress/config.ts). */
  YUGATE_DEV_ORIGINS?: string;
  YUGATE_DEV_DOH_URL?: string;
  /** One-time secret for registering the first passkey; deleted after use. */
  YUGATE_SETUP_SECRET?: string;
  /** Key-encryption key `k1` that wraps credential data keys: base64 of 32 bytes (ADR-0004). */
  YUGATE_KEK_K1?: string;
  /** Set by the object for its page handlers; never a binding. */
  OWNER?: { storage: DurableObjectStorage; setupLimiter: SetupLimiter; authorize: AuthorizeState; tokens: TokenState; mcp: McpState };
  /** Added by the OAuth library for its default handler. */
  OAUTH_PROVIDER?: OAuthHelpers;
  /** Rate Limiting bindings; skipped when unbound (ADR-0010). */
  RL_ANON?: RateLimit;
  RL_TOKEN?: RateLimit;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Cloudflare {
    // eslint-disable-next-line @typescript-eslint/no-empty-object-type
    interface Env extends YugateEnv {}
  }
}
type YugateEnv = Env;
