// A gateway with fake upstreams, grants and harness clients, for the `/mcp` tests (001 plan step 7).
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { sealCredential } from "../../src/connections/credentials";
import { saveConnection } from "../../src/connections/store";
import type { Env } from "../../src/env";
import { type Owner, seedProfiles } from "../authorize/helpers";
import { asOwner, newGrant } from "../token/helpers";
import { ISSUER } from "../helpers";
import { FakeUpstream } from "./upstream";

export { rows } from "../authorize/helpers";
export const KEK = btoa("k".repeat(32));
export type { Owner };

export interface Reply {
  status: number;
  headers: Headers;
  /** Every JSON-RPC message in the body, JSON or event stream. */
  messages: Array<Record<string, any>>; // eslint-disable-line @typescript-eslint/no-explicit-any
  /** The last message that carries an `id`. */
  final?: Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
  text: string;
}

export async function readReply(response: Response): Promise<Reply> {
  const text = await response.text();
  const messages: Reply["messages"] = [];
  if ((response.headers.get("Content-Type") ?? "").includes("text/event-stream")) {
    for (const block of text.split(/\r?\n\r?\n/)) {
      const data = block.split(/\r?\n/).filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trimStart()).join("\n");
      if (data) messages.push(JSON.parse(data));
    }
  } else if (text.startsWith("{") || text.startsWith("[")) {
    const parsed = JSON.parse(text);
    messages.push(...(Array.isArray(parsed) ? parsed : [parsed]));
  }
  const final = [...messages].reverse().find((m) => "id" in m);
  return { status: response.status, headers: response.headers, messages, final, text };
}

export interface Harness {
  grantId: string;
  token: string;
  profile: string;
  /** One JSON-RPC request, 2025-style (no handshake: the gateway keeps no sessions). */
  rpc(method: string, params?: unknown, options?: { id?: number; token?: string; headers?: Record<string, string> }): Promise<Reply>;
  /** The harness's own request, as bytes, for tests of the raw wire. */
  raw(body: string, headers?: Record<string, string>): Promise<Response>;
  /** A connected SDK client: the 2026-07-28 era, or the 2025-11-25 `initialize` handshake. */
  client(era: "modern" | "legacy", options?: { urlElicitation?: boolean }): Promise<Client>;
}

export type Era = "2026-07-28" | "2025-11-25" | "2025-06-18";
export const ERAS: Era[] = ["2026-07-28", "2025-11-25", "2025-06-18"];

export interface ToolListed {
  name: string;
  description?: string;
  title?: string;
  inputSchema?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface Session {
  era: Era;
  /** `tools/list`, with the result object as it came. */
  list(): Promise<{ tools: ToolListed[]; result: Record<string, any> }>; // eslint-disable-line @typescript-eslint/no-explicit-any
  /** `tools/call`: the result, or the JSON-RPC error. */
  call(
    name: string,
    args?: Record<string, unknown>,
    options?: { onprogress?: (p: { progress: number; message?: string }) => void; signal?: AbortSignal },
  ): Promise<{ result?: Record<string, any>; error?: { code: number; message: string; data?: unknown } }>; // eslint-disable-line @typescript-eslint/no-explicit-any
  /** The text of the last HTTP response the harness received. */
  lastText(): string;
  /** Headers of every response, in order. */
  headers: Headers[];
}

export interface Gw {
  owner: Owner;
  upstreams: Map<string, FakeUpstream>;
  /** Adds an API-key connection `label` to the named profiles (`default` unless told). */
  connect(label: string, options?: { profiles?: string[]; upstream?: FakeUpstream; apiKeyHeader?: string }): Promise<{ id: string; upstream: FakeUpstream }>;
  /** A new grant for the profile, with its token. */
  grant(profile?: string): Promise<Harness>;
  /** A harness of this era for the grant. */
  session(harness: Harness, era: Era, options?: { urlElicitation?: boolean }): Promise<Session>;
  /** Everything the object has sent to the upstream with this label, by JSON-RPC method. */
  sent(label: string): string[];
  rows<T extends Record<string, SqlStorageValue>>(query: string, ...args: unknown[]): T[];
}

const profileId = (name: string) => (name === "default" ? "default" : `id-${name}`);

export function withGateway<T>(fn: (gw: Gw) => Promise<T>): Promise<T> {
  return asOwner(async (owner) => {
    const holder = owner.instance as unknown as { env: Env };
    holder.env = { ...holder.env, YUGATE_KEK_K1: KEK } as Env;
    const upstreams = new Map<string, FakeUpstream>();
    const byHost = new Map<string, FakeUpstream>();
    owner.instance.mcp.transport = (destination) => (input, init) => {
      const upstream = byHost.get(new URL("origin" in destination ? destination.origin : destination.url).hostname);
      if (!upstream) throw new Error(`no fake upstream for ${JSON.stringify(destination)}`);
      return upstream.fetch(input as RequestInfo, init);
    };
    const known = new Set(["default"]);
    const gw: Gw = {
      owner,
      upstreams,
      async connect(label, { profiles = ["default"], upstream, apiKeyHeader } = {}) {
        const fake = upstream ?? new FakeUpstream(`canary-${label}-key`);
        const fresh = profiles.filter((p) => !known.has(p));
        if (fresh.length) seedProfiles(owner, fresh);
        for (const p of fresh) known.add(p);
        const id = crypto.randomUUID().replaceAll("-", "");
        const apiKey = await sealCredential(holder.env, id, "api_key", fake.key);
        const saved = saveConnection(owner.state.storage, {
          id, label, url: `https://${label}.test/mcp`, auth: "api_key", apiKey, apiKeyHeader, profileIds: profiles.map(profileId),
        });
        if (!saved) throw new Error(`label ${label} exists`);
        upstreams.set(label, fake);
        byHost.set(`${label}.test`, fake);
        return { id, upstream: fake };
      },
      async grant(profile = "default") {
        if (!known.has(profile)) {
          seedProfiles(owner, [profile]);
          known.add(profile);
        }
        const { tokens, grantId } = await newGrant(owner, undefined, profileId(profile));
        const token = tokens.access_token;
        const raw = (body: string, headers: Record<string, string> = {}, bearer = token) =>
          owner.instance.fetch(
            new Request(`${ISSUER}/mcp`, {
              method: "POST",
              headers: {
                Authorization: `Bearer ${bearer}`,
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                ...headers,
              },
              body,
            }),
          );
        return {
          grantId, token, profile,
          raw: (body, headers) => raw(body, headers),
          async rpc(method, params, { id = 1, token: bearer = token, headers } = {}) {
            return readReply(await raw(JSON.stringify({ jsonrpc: "2.0", id, method, params }), headers, bearer));
          },
          async client(era, { urlElicitation = false } = {}) {
            const client = new Client(
              { name: "harness", version: "1.0.0" },
              {
                capabilities: urlElicitation ? { elicitation: { url: {} } } : {},
                ...(era === "modern" ? { versionNegotiation: { mode: { pin: "2026-07-28" } } } : {}),
              },
            );
            const send = (input: string | URL, init?: RequestInit) => owner.instance.fetch(new Request(input, init));
            await client.connect(
              new StreamableHTTPClientTransport(new URL(`${ISSUER}/mcp`), {
                fetch: send as typeof fetch,
                requestInit: { headers: { Authorization: `Bearer ${token}` } },
              }),
            );
            return client;
          },
        };
      },
      async session(harness, era, { urlElicitation = false } = {}) {
        const texts: string[] = [];
        const headers: Headers[] = [];
        const spy = async (input: string | URL, init?: RequestInit) => {
          const response = await owner.instance.fetch(new Request(input, init));
          headers.push(response.headers);
          const copy = response.clone();
          void copy.text().then((t) => texts.push(t), () => {});
          return response;
        };
        const lastText = () => texts[texts.length - 1] ?? "";
        const errorOf = (e: unknown) => {
          const { code, message, data } = e as { code: number; message: string; data?: unknown };
          return { code, message, data };
        };
        if (era === "2025-06-18") {
          await harness.rpc("initialize", {
            protocolVersion: "2025-06-18",
            capabilities: urlElicitation ? { elicitation: { url: {} } } : {},
            clientInfo: { name: "older", version: "1" },
          });
          let id = 10;
          return {
            era, headers, lastText,
            async list() {
              const reply = await harness.rpc("tools/list", {}, { id: ++id });
              headers.push(reply.headers);
              texts.push(reply.text);
              return { tools: reply.final?.result?.tools ?? [], result: reply.final?.result ?? {} };
            },
            async call(name, args = {}) {
              const reply = await harness.rpc("tools/call", { name, arguments: args }, { id: ++id });
              headers.push(reply.headers);
              texts.push(reply.text);
              return { result: reply.final?.result, error: reply.final?.error };
            },
          };
        }
        const client = new Client(
          { name: "harness", version: "1.0.0" },
          {
            capabilities: urlElicitation ? { elicitation: { url: {} } } : {},
            ...(era === "2026-07-28" ? { versionNegotiation: { mode: { pin: "2026-07-28" } } } : {}),
          },
        );
        await client.connect(
          new StreamableHTTPClientTransport(new URL(`${ISSUER}/mcp`), {
            fetch: spy as typeof fetch,
            requestInit: { headers: { Authorization: `Bearer ${harness.token}` } },
          }),
        );
        return {
          era, headers, lastText,
          async list() {
            const result = await client.listTools(undefined, { cacheMode: "bypass" });
            return { tools: result.tools as ToolListed[], result: result as Record<string, any> }; // eslint-disable-line @typescript-eslint/no-explicit-any
          },
          async call(name, args = {}, options = {}) {
            try {
              const result = await client.callTool({ name, arguments: args }, options);
              return { result: result as Record<string, any> }; // eslint-disable-line @typescript-eslint/no-explicit-any
            } catch (error) {
              return { error: errorOf(error) };
            }
          },
        };
      },
      sent: (label) => (upstreams.get(label)?.requests ?? []).map((r) => r.rpc ?? "?"),
      rows: (query, ...args) => owner.state.storage.sql.exec(query, ...args).toArray() as never,
    };
    void sealCredential;
    return fn(gw);
  });
}
