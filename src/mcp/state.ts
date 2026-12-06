/** What the object keeps in memory for `/mcp` (ADR-0010): nothing here is ever written to storage. */
import type { Client } from "@modelcontextprotocol/client";
import { Slots } from "../authorize/concurrency";
import type { Destination } from "../egress/guard";
import { credentialedFetch } from "../egress/install";
import { oauthCredentials } from "../connections/oauth-credentials";
import type { CredentialProvider, Acquired } from "./credentials";
import { RateBuckets } from "./buckets";
import { Semaphore } from "./limits";
import type { ExposedTool } from "./definition";

/** How a request to an upstream server is sent; tests replace it. */
export type UpstreamTransport = (
  destination: Destination,
  kind: "tools_list" | "tool_call" | "token",
  /** The authorization point, run synchronously at the last moment before the bytes go out. */
  beforeSend?: () => boolean,
) => typeof fetch;

/** A connection's tools as last fetched (or last stored, when the upstream failed). */
export interface CatalogEntry {
  generation: number;
  /** Until when it is served without asking the upstream again. */
  expiresAt: number;
  stale: boolean;
  /** By exposed name. */
  tools: ExposedTool[];
}

export const MAX_CALLS = 32;
export const MAX_COLD_CATALOGS = 4;
export const MAX_FAN_OUT = 12;

export class McpState {
  /** The object's storage, for the credential writes that must be one transaction. Set by the object. */
  storage?: DurableObjectStorage;
  transport: UpstreamTransport = credentialedFetch as UpstreamTransport;
  /** Anonymous requests (discovery of an upstream's metadata); the guarded global `fetch`. Tests replace it. */
  anonymous: typeof fetch = (input, init) => globalThis.fetch(input, init);
  credentials: CredentialProvider = oauthCredentials(this);
  /** Refreshes under way, one per (connection, generation): a second 401 waits for the first (ADR-0012). */
  readonly refreshing = new Map<string, Promise<Acquired | null>>();
  /** Tool calls in flight, all grants together. */
  readonly calls = new Slots(MAX_CALLS);
  /** Catalog fetches that ask the upstream. */
  readonly coldFetches = new Semaphore(MAX_COLD_CATALOGS);
  readonly catalogs = new Map<string, CatalogEntry>();
  readonly fetching = new Map<string, Promise<CatalogEntry | null>>();
  readonly clients = new Map<string, Promise<Client>>();
  /**
   * The precise limits behind the Worker's coarse ones (ADR-0010), per client IP and route, for
   * routes that anonymous traffic can reach and that spend a row or a secret: twice the edge's numbers.
   */
  readonly rate = { RL_ANON: new RateBuckets(40, 60_000), RL_TOKEN: new RateBuckets(120, 60_000) };
  /** Reconnect links offered per grant: a harness that keeps calling a dead connection gets the plain error (plan step 9). */
  readonly reconnects = new RateBuckets(10, 60_000);
  /** When each connection's stored catalog rows were last stamped. */
  readonly stamped = new Map<string, number>();
}
