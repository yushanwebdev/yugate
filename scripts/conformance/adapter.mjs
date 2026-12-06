// The test adapter of Signal step 1 (docs/work/001): the suite's server scenarios send no token and
// call the reference tools by their own names. This proxy adds a valid bearer token for profile
// `conf`, and maps `conf__<tool>` (what the gateway exposes) back to `<tool>` (what the suite
// asks for). Nothing else changes in either direction.
/* global fetch, TextDecoder */
import { createServer } from "node:http";
import { Buffer } from "node:buffer";

const PREFIX = "conf__";

/** Starts the adapter on a free loopback port; `close()` stops it. */
export async function startAdapter({ gateway, token }) {
  const toReference = (text) => text.replaceAll(`"${PREFIX}`, '"');
  const server = createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    let body = chunks.length ? Buffer.concat(chunks).toString("utf8") : undefined;
    if (body && request.method === "POST") {
      // Batches and single messages alike: a message names its tool in `params.name`.
      try {
        const parsed = JSON.parse(body);
        for (const message of Array.isArray(parsed) ? parsed : [parsed]) {
          if (message?.method === "tools/call" && typeof message.params?.name === "string") {
            message.params.name = PREFIX + message.params.name;
          }
        }
        body = JSON.stringify(parsed);
      } catch {
        // Not JSON: the gateway will refuse it, as it should.
      }
    }
    const headers = {};
    for (const [name, value] of Object.entries(request.headers)) {
      if (!["content-length", "connection", "authorization"].includes(name)) headers[name] = value;
    }
    headers.authorization = `Bearer ${token}`;
    // The adapter's own address stands for the gateway's: a Host or Origin naming it is the issuer's.
    // Any other (a rebinding attempt) goes through as it is, and the gateway refuses it.
    const own = new Set([`localhost:${server.address().port}`, `127.0.0.1:${server.address().port}`]);
    const issuer = new globalThis.URL(gateway);
    if (own.has(headers.host ?? "")) headers.host = issuer.host;
    if (headers.origin && own.has(headers.origin.replace(/^https?:\/\//, ""))) headers.origin = issuer.origin;
    // The client mirrors the tool name in a header (SEP-2243); the gateway checks that they agree.
    if (headers["mcp-name"] && body?.includes('"tools/call"')) headers["mcp-name"] = PREFIX + headers["mcp-name"];
    const upstream = await fetch(`${gateway}${request.url}`, { method: request.method, headers, body }).catch((error) => {
      console.error("adapter:", error.message);
      return null;
    });
    if (!upstream) {
      response.writeHead(502).end();
      return;
    }
    const out = {};
    upstream.headers.forEach((value, name) => {
      if (!["content-length", "content-encoding", "transfer-encoding", "connection"].includes(name)) out[name] = value;
    });
    response.writeHead(upstream.status, out);
    if (!upstream.body) return void response.end();
    const decoder = new TextDecoder();
    let pending = "";
    for await (const chunk of upstream.body) {
      pending += decoder.decode(chunk, { stream: true });
      const cut = pending.lastIndexOf("\n");
      if (cut < 0) continue;
      response.write(toReference(pending.slice(0, cut + 1)));
      pending = pending.slice(cut + 1);
    }
    response.end(toReference(pending));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  return { url: `http://127.0.0.1:${port}`, close: () => new Promise((resolve) => server.close(resolve)) };
}
