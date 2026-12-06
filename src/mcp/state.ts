/** What the object keeps in memory for `/mcp` (ADR-0010): nothing here is ever written to storage. */
import { credentialedFetch } from "../egress/install";
import type { Destination } from "../egress/guard";

/** How a request to an upstream server is sent; tests replace it. */
export type UpstreamTransport = (destination: Destination, kind: "tools_list" | "tool_call") => typeof fetch;

export class McpState {
  transport: UpstreamTransport = credentialedFetch as UpstreamTransport;
}
