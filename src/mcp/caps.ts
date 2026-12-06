/**
 * What a 2025-era harness declared at `initialize` (ADR-0011): stateless serving keeps no
 * handshake, so yugate remembers, per grant, the revision and whether URL-mode elicitation was
 * declared. Recorded at each `initialize`; read by the reconnect elicitation (plan step 9).
 */
export interface Initialize {
  protocolVersion: string;
  urlElicitation: boolean;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** The `initialize` request(s) in a parsed body, in the shape the library defines them. */
export function initializeOf(body: unknown): Initialize | null {
  for (const message of Array.isArray(body) ? body : [body]) {
    if (!isRecord(message) || message.method !== "initialize" || !isRecord(message.params)) continue;
    const { protocolVersion, capabilities } = message.params;
    if (typeof protocolVersion !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(protocolVersion)) continue;
    const elicitation = isRecord(capabilities) && isRecord(capabilities.elicitation) ? capabilities.elicitation : undefined;
    return { protocolVersion, urlElicitation: elicitation !== undefined && isRecord(elicitation.url) };
  }
  return null;
}

export function recordCaps(sql: SqlStorage, grantId: string, declared: Initialize, now = Date.now()): void {
  sql.exec(
    "INSERT OR REPLACE INTO client_caps (grant_id, protocol_version, url_elicitation, updated_at) VALUES (?, ?, ?, ?)",
    grantId,
    declared.protocolVersion,
    declared.urlElicitation ? 1 : 0,
    now,
  );
}
