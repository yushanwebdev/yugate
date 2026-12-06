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
import { Unavailable, type Acquired } from "./credentials";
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
  /** The connection's sign-in ended while this request was being made (kept for the same reason). */
  unavailable?: Unavailable;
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

function upstreamFetch({ state, sql, keks }: UpstreamDeps, connection: ConnectionInfo): typeof fetch {
  const origin = new URL(connection.url).origin;
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const scope = scopes.getStore();
    // The SDK opens a GET stream and ends sessions with DELETE; neither is wanted (no sessions).
    if (init?.method === "GET" || init?.method === "DELETE") return new Response(null, { status: 405 });
    if (!scope) throw new Refused("no scope");
    const kind = scope.kind === "call" ? "tool_call" : "tools_list";
    /** One request with the scope's current credential, after the authorization point. */
    const attempt = async (): Promise<Response> => {
      const headers = new Headers(init?.headers);
      for (const name of ["Authorization", "Cookie", "Proxy-Authorization"]) headers.delete(name);
      for (const [name, value] of Object.entries(scope.acquired.headers)) headers.set(name, value);
      const allowed = () => {
        if (!scope.principal || stillAllowed(sql, scope.principal, { id: scope.connection.id, generation: scope.acquired.generation })) return true;
        scope.refused = true;
        return false;
      };
      // The authorization point, early: no point resolving a name for a request that is already refused.
      if (!allowed()) throw new Refused("not allowed");
      // And again at the final transport boundary, after DNS and body preparation, with nothing awaited between it and the send.
      const send = state.transport({ origin }, kind, allowed);
      const started = Date.now();
      try {
        return await send(input, { ...init, headers });
      } catch (error) {
        if (scope.refused) throw new Refused("not allowed");
        if (error instanceof EgressError) scope.egress = error;
        throw error;
      } finally {
        scope.upstreamMs.value += Date.now() - started;
      }
    };
    const first = await attempt();
    const provider = state.credentials;
    if (first.status !== 401 || scope.connection.kind !== "oauth" || !provider.refresh) return first;
    // The upstream refused the access token: one refresh (shared with any concurrent caller), one retry.
    let next: Acquired | null;
    try {
      next = await provider.refresh({ sql, keks }, scope.connection, scope.acquired);
    } catch (error) {
      if (error instanceof Unavailable) scope.unavailable = error;
      if (error instanceof EgressError) scope.egress = error;
      void first.body?.cancel().catch(() => {});
      throw error;
    }
    if (!next || next.generation !== scope.acquired.generation) return first;
    void first.body?.cancel().catch(() => {});
    // Both the token that failed and its successor stay among the secrets to redact.
    scope.acquired = { ...next, secrets: [...new Set([...next.secrets, ...scope.acquired.secrets])] };
    // Back through the authorization point: the connection may have left the profile while the refresh ran.
    return attempt();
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
