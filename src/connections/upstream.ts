/**
 * Asks an upstream server for its tools, once, to show the owner before a connection is saved.
 * Every request goes through the credentialed egress policy: its own origin only, no redirects.
 */
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { EgressError } from "../egress/error";
import { credentialedFetch } from "../egress/install";

export async function discoverTools(url: string, apiKey: string | null, apiKeyHeader: string | null = null) {
  const target = new URL(url);
  const send = credentialedFetch({ origin: target.origin }, "tools_list");
  // Kept here because the SDK wraps what its fetch throws.
  let refused: EgressError | undefined;
  const fetch = async (input: string | URL, init?: RequestInit) => {
    const headers = new Headers(init?.headers);
    if (apiKey !== null) {
      if (apiKeyHeader) headers.set(apiKeyHeader, apiKey);
      else headers.set("Authorization", `Bearer ${apiKey}`);
    }
    try {
      return await send(input, { ...init, headers });
    } catch (error) {
      if (error instanceof EgressError) refused = error;
      throw error;
    }
  };
  const client = new Client({ name: "yugate", version: "0.0.0" }, { versionNegotiation: { mode: "auto" } });
  try {
    await client.connect(new StreamableHTTPClientTransport(target, { fetch }));
    const { tools } = await client.listTools();
    return tools.map((tool) => ({ name: tool.name, description: tool.description ?? "" }));
  } catch (error) {
    throw refused ?? error;
  } finally {
    await client.close().catch(() => {});
  }
}
