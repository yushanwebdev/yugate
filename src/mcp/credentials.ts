/**
 * The connection's credential for one request (plan "Shape": credential, then authorization
 * point). A small interface so plan step 8 can add OAuth refresh behind it without touching the
 * call path: `acquire` may wait (a refresh), and says which generation of the connection the
 * credential belongs to, so the authorization point can refuse a credential that went stale.
 */
import { readCredential } from "../connections/credentials";
import { KekMissing, type CredentialKind, type KekSource } from "../crypto/envelope";
import type { ConnectionInfo } from "./connections";

export interface Acquired {
  /** The connection's generation when the credential was read. */
  generation: number;
  /** Headers to add to the upstream request. */
  headers: Record<string, string>;
  /** Every credential of the connection, to redact from whatever comes back. */
  secrets: string[];
}

/** Why a connection cannot be used now; the message is safe to show a harness. */
export class Unavailable extends Error {
  constructor(
    readonly label: string,
    readonly reason: "needs_signin" | "key_missing",
    readonly kekId?: string,
  ) {
    super(
      reason === "key_missing"
        ? `Connection ${label} cannot be used: key ${kekId ?? "?"} is not configured on the gateway.`
        : `Connection ${label} needs to be signed in again. Run: yugate connection signin ${label}`,
    );
  }
}

export interface CredentialProvider {
  acquire(deps: { sql: SqlStorage; keks: KekSource }, connection: ConnectionInfo, signal?: AbortSignal): Promise<Acquired>;
  /**
   * After the upstream refused `rejected`: a credential to try once more, or null when there is none
   * to try (the connection was signed in again meanwhile, or the refresh failed for now). Throws
   * `Unavailable` when the upstream ended the sign-in. Absent for providers that cannot refresh.
   */
  refresh?(deps: { sql: SqlStorage; keks: KekSource }, connection: ConnectionInfo, rejected: Acquired): Promise<Acquired | null>;
}

export const KINDS: CredentialKind[] = ["api_key", "access_token", "refresh_token", "client_secret"];

/** Credentials as stored: an API key or access token is sent as `Authorization: Bearer` (an API key in its connection's own header, bare, when it has one); nothing refreshes. */
export const storedCredentials: CredentialProvider = {
  async acquire({ sql, keks }, connection) {
    if (connection.status !== "ready") throw new Unavailable(connection.label, "needs_signin");
    const secrets: string[] = [];
    const values = new Map<CredentialKind, string>();
    try {
      for (const kind of KINDS) {
        const value = await readCredential(sql, keks, connection.id, kind);
        if (value) {
          values.set(kind, value);
          secrets.push(value);
        }
      }
    } catch (error) {
      if (error instanceof KekMissing) throw new Unavailable(connection.label, "key_missing", error.kekId);
      throw error;
    }
    // An API key, or the access token of a connection that signed in with OAuth, goes as a Bearer.
    const key = connection.kind === "oauth" ? values.get("access_token") : values.get("api_key");
    if (connection.kind !== "none" && key === undefined) throw new Unavailable(connection.label, "needs_signin");
    const headers: Record<string, string> = {};
    if (key !== undefined) {
      if (connection.kind === "api_key" && connection.apiKeyHeader) headers[connection.apiKeyHeader] = key;
      else headers.Authorization = `Bearer ${key}`;
    }
    return { generation: connection.generation, headers, secrets };
  },
};
