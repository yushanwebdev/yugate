/**
 * Asks an upstream server for its tools, once, to show the owner before a connection is saved.
 * Every request goes through the credentialed egress policy: its own origin only, no redirects.
 */
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { credentialedFetch } from "../egress/install";

export async function discoverTools(url: string, apiKey: string | null) {
  const target = new URL(url);
  const send = credentialedFetch({ origin: target.origin }, "tools_list");
  const fetch = (input: string | URL, init?: RequestInit) => {
    const headers = new Headers(init?.headers);
    if (apiKey !== null) headers.set("Authorization", `Bearer ${apiKey}`);
    return send(input, { ...init, headers });
  };
  const client = new Client({ name: "yugate", version: "0.0.0" }, { versionNegotiation: { mode: "auto" } });
  try {
    await client.connect(new StreamableHTTPClientTransport(target, { fetch }));
    const { tools } = await client.listTools();
    return tools.map((tool) => ({ name: tool.name, description: tool.description ?? "" }));
  } finally {
    await client.close().catch(() => {});
  }
}
