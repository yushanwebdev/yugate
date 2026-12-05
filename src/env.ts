import type { Gateway } from "./gateway";

export interface Env {
  GATEWAY: DurableObjectNamespace<Gateway>;
  /** The gateway's public origin, e.g. https://gate.example.com. */
  YUGATE_ISSUER?: string;
  /** Local runs only, with a loopback issuer (src/egress/config.ts). */
  YUGATE_DEV_ORIGINS?: string;
  YUGATE_DEV_DOH_URL?: string;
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
