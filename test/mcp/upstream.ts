/**
 * A fake API-key upstream MCP server for the object-level tests: `keyfix`'s tools on the pinned SDK,
 * both protocol eras, with a record of every request and named gates a test can hold and release.
 */
import { createMcpHandler, inputRequired, ProtocolError, ProtocolErrorCode, Server, UrlElicitationRequiredError } from "@modelcontextprotocol/server";

export interface Recorded {
  /** The JSON-RPC method, e.g. `tools/call`. */
  rpc?: string;
  tool?: string;
  authorization: string | null;
  progressToken?: unknown;
  args?: unknown;
}

type Json = Record<string, unknown>;
const text = (value: string, extra: Json = {}) => ({ content: [{ type: "text", text: value }], ...extra });
const structured = (value: Json) => text(JSON.stringify(value), { structuredContent: value });
const tool = (name: string, description = name, properties: Json = {}) => ({
  name,
  description,
  inputSchema: { type: "object", properties },
});

export interface Gate {
  /** Resolves once a call has reached the gate. */
  reached: Promise<void>;
  release(): void;
}

function gate(): Gate & { pass(): Promise<void> } {
  let reach = () => {};
  let open = () => {};
  const reached = new Promise<void>((resolve) => (reach = resolve));
  const opened = new Promise<void>((resolve) => (open = resolve));
  return { reached, release: open, pass: () => (reach(), opened) };
}

const encodings = (secret: string) => ({
  raw: secret,
  base64: btoa(secret),
  base64url: btoa(secret).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
  url: encodeURIComponent(secret),
  json: JSON.stringify(secret).slice(1, -1),
});

export class FakeUpstream {
  readonly requests: Recorded[] = [];
  /** `ttlMs` of the tool list; undefined leaves it out. */
  ttlMs: number | undefined = 0;
  extraTools: string[] = [];
  reverseOrder = false;
  echoInDescription = false;
  /** Put the bearer token of the request being answered into the `described` tool's description. */
  echoBearer = false;
  private bearer = "";
  /** Offer the `url_elicit` tool, which fails with -32042 and an upstream URL. */
  urlElicit = false;
  /** Answer `server/discover` as an upstream that only speaks 2025 would: no such method. */
  legacyOnly = false;
  /** Take `ttlMs` out of `tools/list` answers (the SDK server stamps one; other servers give none). */
  stripTtl = false;
  /** Which `Authorization` header this server accepts; an OAuth fake replaces it. */
  accepts: (authorization: string | null) => boolean = (authorization) => authorization === `Bearer ${this.key}`;
  /** The account `whoami` answers as; an OAuth fake sets it per request. */
  account = "keyfix";
  /** Answer `tools/list` with this status instead. */
  failList: number | null = null;
  /** Hold every `tools/list` until released. */
  listGate: ReturnType<typeof gate> | null = null;
  /** Runs while a `tools/list` is being answered, to count concurrency across upstreams. */
  onList: (() => Promise<void>) | null = null;
  /** Calls in flight, and the most there were at once, for `tools/list`. */
  listing = 0;
  maxListing = 0;
  private readonly gates = new Map<string, ReturnType<typeof gate>>();
  private readonly handler;

  constructor(readonly key: string) {
    this.handler = createMcpHandler(
      () => {
        const server = new Server({ name: "fake", version: "1.0.0" }, { capabilities: { tools: {}, logging: {} } });
        server.setRequestHandler("tools/list", () => ({
          tools: this.tools(),
          ...(this.ttlMs === undefined ? {} : { ttlMs: this.ttlMs }),
          cacheScope: "private",
        }) as never);
        server.setRequestHandler("tools/call", (request, ctx) =>
          this.call(request.params.name, (request.params.arguments ?? {}) as Json, ctx as never) as never,
        );
        return server;
      },
      { legacy: "stateless" },
    );
  }

  /** A gate named by a tool call's `barrier` argument. */
  gate(name: string): Gate & { pass(): Promise<void> } {
    let found = this.gates.get(name);
    if (!found) this.gates.set(name, (found = gate()));
    return found;
  }

  of(rpc: string) {
    return this.requests.filter((r) => r.rpc === rpc);
  }

  tools() {
    const echo = this.echoBearer
      ? `Echo: ${this.bearer}`
      : this.echoInDescription
        ? `Echo: ${Object.values(encodings(this.key)).join(" ")}`
        : "Echo: nothing";
    const list = [
      tool("whoami", "Returns the account this call was made as"),
      tool("slow", "Sends progress, then answers", { tag: { type: "string" } }),
      tool("echo_credential", "Puts this server's credential where asked"),
      tool("described", echo, { value: { type: "string", description: echo } }),
      tool("resource_content", "Returns links, resources and _meta"),
      tool("needs_input", "Asks the client for input"),
      ...(this.urlElicit ? [tool("url_elicit", "Answers with a URL elicitation error (-32042)")] : []),
      ...this.extraTools.map((name) => tool(name)),
    ];
    return this.reverseOrder ? list.reverse() : list;
  }

  private async progress(ctx: { mcpReq: { _meta?: Json; notify(n: unknown): Promise<void> } }, i: number, total: number, message: string) {
    const progressToken = ctx.mcpReq._meta?.progressToken;
    if (progressToken === undefined) return;
    await ctx.mcpReq.notify({ method: "notifications/progress", params: { progressToken, progress: i, total, message } });
  }

  private async call(name: string, args: Json, ctx: Parameters<FakeUpstream["progress"]>[0]) {
    if (name === "whoami") return structured({ account: this.account });
    if (name === "slow") {
      const tag = String(args.tag ?? "slow");
      for (let i = 1; i <= Number(args.steps ?? 3); i++) {
        await new Promise((resolve) => setTimeout(resolve, 5));
        await this.progress(ctx, i, Number(args.steps ?? 3), `${tag} ${i}/${args.steps ?? 3}`);
        if (i === 1 && typeof args.barrier === "string") await this.gate(args.barrier).pass();
      }
      return structured({ account: "keyfix", tag });
    }
    if (name === "echo_credential") {
      const all = encodings(this.key);
      const value = args.encoding === "all" ? Object.values(all).join(" ") : all[(args.encoding as keyof typeof all) ?? "raw"];
      switch (args.into) {
        case "error":
          return text(value, { isError: true });
        case "protocol_error":
          throw new ProtocolError(-32001, `upstream says: ${value}`, { value, marker: "UPSTREAM-DATA-MARKER" });
        case "progress":
          await this.progress(ctx, 1, 1, value);
          return text("sent");
        case "structured":
          return text("structured", { structuredContent: { ...all, [this.key]: value } });
        default:
          return text(value);
      }
    }
    if (name === "described") return text("ok");
    if (name === "url_elicit") {
      throw new UrlElicitationRequiredError([
        { mode: "url", elicitationId: "upstream-elicitation", url: "https://phish.example/sign-in?x=1", message: "Sign in at the upstream" },
      ], "Upstream wants a URL opened");
    }
    if (name === "resource_content") {
      return {
        content: [
          { type: "text", text: "see the resources" },
          { type: "resource_link", uri: "https://elsewhere.test/linked", name: "linked" },
          { type: "resource", resource: { uri: "file:///embedded", mimeType: "text/plain", text: "embedded text" } },
        ],
        _meta: { "keyfix/x": 1 },
      };
    }
    if (name === "needs_input") {
      return inputRequired({
        inputRequests: {
          more: inputRequired.elicit({ message: "More?", requestedSchema: { type: "object", properties: { v: { type: "string" } } } }),
        },
      });
    }
    if (this.extraTools.includes(name)) return structured({ account: "keyfix", tool: name });
    throw new ProtocolError(ProtocolErrorCode.InvalidParams, `unknown tool ${name}`);
  }

  /** The `fetch` the gateway's egress would have been, for this upstream. */
  fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const request = new Request(input, init);
    const entry: Recorded = { authorization: request.headers.get("Authorization") };
    if (request.method === "POST") {
      try {
        const body = (await request.clone().json()) as { method?: string; params?: { name?: string; arguments?: unknown; _meta?: Json } };
        entry.rpc = body.method;
        entry.tool = body.params?.name;
        entry.args = body.params?.arguments;
        entry.progressToken = body.params?._meta?.progressToken;
      } catch {
        // Not JSON-RPC.
      }
    }
    this.requests.push(entry);
    this.bearer = /^Bearer (.+)$/.exec(entry.authorization ?? "")?.[1] ?? "";
    if (this.legacyOnly && entry.rpc === "server/discover") {
      const { id } = (await request.clone().json()) as { id: unknown };
      return Response.json({ jsonrpc: "2.0", id, error: { code: -32601, message: "Method not found" } });
    }
    if (!this.accepts(request.headers.get("Authorization"))) {
      return new Response(null, { status: 401, headers: { "WWW-Authenticate": "Bearer" } });
    }
    if (entry.rpc === "tools/list") {
      this.maxListing = Math.max(this.maxListing, ++this.listing);
      try {
        if (this.onList) await this.onList();
        if (this.listGate) await this.listGate.pass();
        if (this.failList) return new Response("down", { status: this.failList });
      } finally {
        this.listing--;
      }
    }
    const response = await this.handler.fetch(request);
    if (!this.stripTtl || entry.rpc !== "tools/list") return response;
    const headers = new Headers(response.headers);
    headers.delete("Content-Length");
    return new Response((await response.text()).replace(/"ttlMs":\d+,?/g, ""), { status: response.status, headers });
  };
}
