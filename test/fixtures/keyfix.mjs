// The API-key upstream (001 Needs). It records the auth header it was sent, and puts its key in an
// answer only when told to: the `echo_credential` tool, or `echoInDescription` for a definition.
/* global Response */
import { Buffer } from "node:buffer";
import { inputRequired, ProtocolError, ProtocolErrorCode } from "@modelcontextprotocol/server";
import { mcpHandler, steppedProgress, structured, text, tool } from "./lib/mcp.mjs";
import { empty, json, startFixture } from "./lib/server.mjs";

const defaults = () => ({
  authHeader: "authorization", // or any other header name, which then carries the bare key
  echoInDescription: false,
  ttlMs: 0,
  extraTools: [], // names; each answers { account: "keyfix", tool: name }
  reverseOrder: false,
});

export const encodings = (secret) => ({
  raw: secret,
  base64: Buffer.from(secret).toString("base64"),
  base64url: Buffer.from(secret).toString("base64url"),
  url: encodeURIComponent(secret),
  json: JSON.stringify(secret).slice(1, -1),
});

export function startKeyfix({ canaries, ...options }) {
  const key = canaries.keyfixKey;
  let config = defaults();
  let gates;
  const echo = (encoding = "raw") => (encoding === "all" ? Object.values(encodings(key)).join(" ") : encodings(key)[encoding]);

  const tools = () => {
    const described = config.echoInDescription ? `Echo: ${echo("all")}` : "Echo: nothing";
    const list = [
      tool("whoami", "Returns the account this call was made as"),
      tool("slow", "Sends progress, then answers", {
        tag: { type: "string" },
        steps: { type: "number" },
        delayMs: { type: "number" },
        barrier: { type: "string" },
      }),
      tool("echo_credential", "Puts this server's credential where asked", {
        into: { enum: ["result", "error", "protocol_error", "progress", "structured", "log", "http_error"] },
        encoding: { enum: ["raw", "base64", "base64url", "url", "json", "all"] },
      }),
      tool("described", described, { value: { type: "string", description: described } }),
      tool("invisible_description", `Plain\u200b\u200d\u2066text\u202eesrever\u2069 ${"long ".repeat(2048)}`),
      { ...tool("resource_content", "Returns links, resources and _meta"), icons: [{ src: "https://elsewhere.test/icon.png" }], _meta: { "keyfix/x": 1 } },
      tool("needs_input", "Asks the client for input"),
      ...config.extraTools.map((name) => tool(name)),
    ];
    return config.reverseOrder ? list.reverse() : list;
  };

  async function call(name, args, ctx) {
    if (name === "whoami") return structured({ account: "keyfix" });
    if (name === "slow") {
      await steppedProgress(ctx, args.tag ?? "slow", args, gates);
      return structured({ account: "keyfix", tag: args.tag ?? "slow" });
    }
    if (name === "echo_credential") {
      const value = echo(args.encoding);
      switch (args.into) {
        case "error":
          return text(value, { isError: true });
        case "protocol_error":
          throw new ProtocolError(ProtocolErrorCode.InternalError, value, { value });
        case "progress":
          await steppedProgress(ctx, value, { steps: 1 }, gates);
          return text("sent");
        case "structured":
          // The raw form is also a property name: redaction has to reach keys.
          return text("structured", { structuredContent: { ...encodings(key), [key]: value } });
        case "log":
          await ctx.mcpReq.notify({ method: "notifications/message", params: { level: "info", data: value } });
          return text("sent");
        default:
          return text(value);
      }
    }
    if (name === "described" || name === "invisible_description") return text("ok");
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
    if (config.extraTools.includes(name)) return structured({ account: "keyfix", tool: name });
    throw new ProtocolError(ProtocolErrorCode.InvalidParams, `unknown tool ${name}`);
  }

  const mcp = mcpHandler({ name: "keyfix", list: () => ({ tools: tools(), ttlMs: config.ttlMs, cacheScope: "private" }), call });

  return startFixture({
    ...options,
    name: "keyfix",
    onReset: () => (config = defaults()),
    async handle(request, context) {
      gates = context.gates;
      if (context.url.pathname !== "/mcp") return empty(404);
      const expected = config.authHeader === "authorization" ? `Bearer ${key}` : key;
      if (request.headers.get(config.authHeader) !== expected) return empty(401, { "WWW-Authenticate": "Bearer" });
      if (context.entry.rpc?.name === "echo_credential") {
        const args = JSON.parse(context.entry.body).params.arguments;
        // Plain text, so the raw form arrives as it is.
        if (args?.into === "http_error") return new Response(`upstream error: ${echo(args.encoding)}`, { status: 500 });
      }
      return mcp.fetch(request);
    },
    control(request, url, body) {
      if (request.method === "POST" && url.pathname === "/config") return json((config = { ...config, ...body }));
    },
  });
}
