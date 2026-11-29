// Spike 1 entry point. Every request goes to the single SpikeState Durable
// Object, which answers it and records it.

import type { Env } from "./util";

export { SpikeState } from "./state";

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const stub = env.STATE.get(env.STATE.idFromName("global"));
    return stub.fetch(req);
  },
} satisfies ExportedHandler<Env>;
