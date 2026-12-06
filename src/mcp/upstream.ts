/**
 * The SDK client per (connection, generation), kept in memory (plan Choices "Upstream"). Its
 * `fetch` is yugate's own: every upstream request is built here, carries the connection's credential
 * for that one call and nothing of the harness's, passes the authorization point when it is made on
 * behalf of a call, and goes through the credentialed egress policy.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import type { KekSource } from "../crypto/envelope";
import { EgressError } from "../egress/error";
import { stillAllowed, type Principal } from "./authorize";
import type { ConnectionInfo } from "./connections";
import type { Acquired } from "./credentials";
import type { McpState } from "./state";

/** What an upstream request is being made for. */
export interface Scope {
  kind: "catalog" | "call";
  connection: ConnectionInfo;
  acquired: Acquired;
  /** Calls only: the harness's grant, checked again before every request sent for it. */
  principal?: Principal;
  /** Set when the authorization point refused a request of this scope. */
  refused: boolean;
  /** The egress refusal, kept here because the SDK wraps what its `fetch` throws. */
  egress?: EgressError;
  /** Milliseconds spent waiting for the upstream, for `Server-Timing`. */
  upstreamMs: { value: number };
}

export const scopes = new AsyncLocalStorage<Scope>();

/** The authorization point said no: nothing was sent. */
export class Refused extends Error {
  override name = "Refused";
}

export interface UpstreamDeps {
  state: McpState;
  sql: SqlStorage;
  keks: KekSource;
}

function upstreamFetch({ state, sql }: UpstreamDeps, connection: ConnectionInfo): typeof fetch {
  const origin = new URL(connection.url).origin;
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const scope = scopes.getStore();
    // The SDK opens a GET stream and ends sessions with DELETE; neither is wanted (no sessions).
    if (init?.method === "GET" || init?.method === "DELETE") return new Response(null, { status: 405 });
    if (!scope) throw new Refused("no scope");
    const headers = new Headers(init?.headers);
    for (const name of ["Authorization", "Cookie", "Proxy-Authorization"]) headers.delete(name);
    for (const [name, value] of Object.entries(scope.acquired.headers)) headers.set(name, value);
    const send = state.transport({ origin }, scope.kind === "call" ? "tool_call" : "tools_list");
    // The authorization point: no await between this check and handing the request on.
    if (scope.principal && !stillAllowed(sql, scope.principal, { id: scope.connection.id, generation: scope.acquired.generation })) {
      scope.refused = true;
      throw new Refused("not allowed");
    }
    const started = Date.now();
    try {
      return await send(input, { ...init, headers });
    } catch (error) {
      if (error instanceof EgressError) scope.egress = error;
      throw error;
    } finally {
      scope.upstreamMs.value += Date.now() - started;
    }
  }) as typeof fetch;
}

/** The connected client of this connection and generation; a failed connect is not kept. */
export function clientFor(deps: UpstreamDeps, connection: ConnectionInfo): Promise<Client> {
  const { clients } = deps.state;
  const key = `${connection.id}:${connection.generation}`;
  const held = clients.get(key);
  if (held) return held;
  // A newer generation replaces the old client.
  for (const [other, client] of clients) {
    if (other.startsWith(`${connection.id}:`)) {
      clients.delete(other);
      void client.then((c) => c.close()).catch(() => {});
    }
  }
  const created = (async () => {
    const client = new Client(
      { name: "yugate", version: "0.0.0" },
      {
        versionNegotiation: { mode: "auto" },
        inputRequired: { autoFulfill: false },
        // An upstream that gives no `ttlMs` has its tool list kept for 60 s (criterion 8).
        defaultCacheTtlMs: 60_000,
      },
    );
    await client.connect(new StreamableHTTPClientTransport(new URL(connection.url), { fetch: upstreamFetch(deps, connection) }));
    return client;
  })();
  clients.set(key, created);
  created.catch(() => {
    if (clients.get(key) === created) clients.delete(key);
  });
  return created;
}

/** Drops a client that failed, so the next call connects afresh. */
export function dropClient({ state }: UpstreamDeps, connection: ConnectionInfo): void {
  const key = `${connection.id}:${connection.generation}`;
  const held = state.clients.get(key);
  state.clients.delete(key);
  void held?.then((c) => c.close()).catch(() => {});
}
