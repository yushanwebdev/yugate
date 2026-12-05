// What the fixture smoke tests share: the control API and a real MCP client against a fixture.
/* global fetch */
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";

export async function control(fixture, method, path, body) {
  const response = await fetch(`${fixture.control}${path}`, {
    method,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  return { status: response.status, body: text ? JSON.parse(text) : undefined };
}
export const requests = async (fixture) => (await control(fixture, "GET", "/requests")).body.requests;

/** `era` is "modern" (2026-07-28) or "legacy" (initialize). */
export async function connect(fixture, { era = "modern", headers = {}, capabilities } = {}) {
  const client = new Client(
    { name: "smoke", version: "0" },
    { versionNegotiation: { mode: era === "modern" ? { pin: "2026-07-28" } : "legacy" }, capabilities },
  );
  await client.connect(new StreamableHTTPClientTransport(new URL(`${fixture.url}/mcp`), { requestInit: { headers } }));
  return client;
}
