// An MCP server on the pinned SDK, both protocol eras, from a tool list and a call function.
/* global setTimeout */
import { createMcpHandler, Server } from "@modelcontextprotocol/server";

export const text = (value, extra = {}) => ({ content: [{ type: "text", text: value }], ...extra });
export const structured = (value) => text(JSON.stringify(value), { structuredContent: value });
export const tool = (name, description = name, properties = {}) => ({
  name,
  description,
  inputSchema: { type: "object", properties },
});

export async function progress(ctx, i, total, message) {
  const progressToken = ctx.mcpReq._meta?.progressToken;
  if (progressToken === undefined) return;
  await ctx.mcpReq.notify({ method: "notifications/progress", params: { progressToken, progress: i, total, message } });
}

/** `steps` progress messages `<label> i/steps`; a named barrier holds the call after the first one. */
export async function steppedProgress(ctx, label, { steps = 3, delayMs = 20, barrier }, gates) {
  for (let i = 1; i <= steps; i++) {
    await new Promise((resolve) => setTimeout(resolve, delayMs));
    await progress(ctx, i, steps, `${label} ${i}/${steps}`);
    if (i === 1 && barrier) await gates.pass(barrier);
  }
}

/** `list()` returns the tools/list result; `call(name, args, ctx, request)` a tools/call result. */
export function mcpHandler({ name, list, call }) {
  return createMcpHandler(
    ({ authInfo }) => {
      const server = new Server({ name, version: "1.0.0" }, { capabilities: { tools: {}, logging: {} } });
      server.setRequestHandler("tools/list", () => list());
      server.setRequestHandler("tools/call", (request, ctx) =>
        call(request.params.name, request.params.arguments ?? {}, ctx, authInfo),
      );
      return server;
    },
    { legacy: "stateless" },
  );
}
