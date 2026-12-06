/**
 * Single-use links that start an upstream sign-in (001 plan step 8, ADR-0012, ADR-0011). One ticket
 * is bound to a connection and the generation it had, and to a grant when a harness asked for it
 * (plan step 9). Only the SHA-256 of the ticket is stored. Plan step 9 issues its own with
 * `issueTicket(sql, issuer, { purpose: "reconnect", connectionId, grantId, generation })`.
 */
import { grantLiveSql } from "../grants/lifetime";
import { randomToken, sha256Hex } from "../passkeys/session";

export const SIGNIN_TICKET_MS = 5 * 60_000;
export const RECONNECT_TICKET_MS = 10 * 60_000;
export const TICKET_PATH = "/connections/signin";

export type TicketPurpose = "signin" | "reconnect";

export interface TicketRequest {
  purpose: TicketPurpose;
  connectionId: string;
  /** The harness grant a reconnect link was given to; null for the command line's. */
  grantId: string | null;
  /** The connection's generation now: a sign-in since makes the link stale. */
  generation: number;
}

export interface Ticket extends TicketRequest {
  hash: string;
  expiresAt: number;
}

/**
 * A new ticket: its URL (shown once, never stored) and when it ends. Null when nothing was written:
 * the row goes in only if, at that moment, the connection is an OAuth one still at the generation the
 * request names and, for a reconnect, its grant is live and the connection still in the grant's profile.
 * Whatever was awaited before (sealing a state, hashing) cannot make the check stale: the check and the
 * insert are one statement.
 */
export async function issueTicket(
  sql: SqlStorage,
  issuer: URL,
  request: TicketRequest,
  now = Date.now(),
): Promise<{ url: string; expiresAt: number } | null> {
  const token = randomToken();
  const hash = await sha256Hex(token);
  const expiresAt = now + (request.purpose === "signin" ? SIGNIN_TICKET_MS : RECONNECT_TICKET_MS);
  sql.exec("DELETE FROM tickets WHERE expires_at <= ?", now - 60 * 60_000);
  const inserted = sql
    .exec(
      `INSERT INTO tickets (ticket_hash, purpose, connection_id, grant_id, generation, expires_at)
        SELECT ?1, ?2, ?3, ?4, ?5, ?6
        WHERE EXISTS (SELECT 1 FROM connections c WHERE c.id = ?3 AND c.auth_kind = 'oauth' AND c.generation = ?5)
        AND (?2 <> 'reconnect' OR EXISTS (SELECT 1 FROM grant_meta g JOIN profile_connections pc ON pc.profile_id = g.profile_id AND pc.connection_id = ?3
          WHERE g.grant_id = ?4 AND ${grantLiveSql("g", "?7")}))
        RETURNING 1`,
      hash,
      request.purpose,
      request.connectionId,
      request.grantId,
      request.generation,
      expiresAt,
      now,
    )
    .toArray();
  return inserted.length === 1 ? { url: `${issuer.origin}${TICKET_PATH}?ticket=${token}`, expiresAt } : null;
}

type Row = { ticket_hash: string; purpose: TicketPurpose; connection_id: string; grant_id: string | null; generation: number; expires_at: number };
const fromRow = (row: Row): Ticket => ({
  hash: row.ticket_hash,
  purpose: row.purpose,
  connectionId: row.connection_id,
  grantId: row.grant_id,
  generation: row.generation,
  expiresAt: row.expires_at,
});

/**
 * The ticket, if it is unused, unexpired and still for the connection's current generation. A reconnect
 * ticket also needs its grant to be live (not revoked, within its lifetime limits) and the connection to still be in the grant's profile.
 */
export function findTicket(sql: SqlStorage, hash: string, now = Date.now()): Ticket | null {
  const [row] = sql
    .exec<Row & Record<string, SqlStorageValue>>(
      `SELECT t.* FROM tickets t JOIN connections c ON c.id = t.connection_id
        WHERE t.ticket_hash = ?1 AND t.used_at IS NULL AND t.expires_at > ?2 AND c.auth_kind = 'oauth' AND c.generation = t.generation
        AND (t.purpose <> 'reconnect' OR EXISTS (SELECT 1 FROM grant_meta g JOIN profile_connections pc ON pc.profile_id = g.profile_id AND pc.connection_id = t.connection_id
          WHERE g.grant_id = t.grant_id AND ${grantLiveSql("g", "?2")}))`,
      hash,
      now,
    )
    .toArray();
  return row ? fromRow(row) : null;
}

/** Spends the ticket: one caller gets it, however many ask at once. */
export function claimTicket(sql: SqlStorage, hash: string, now = Date.now()): Ticket | null {
  const [row] = sql
    .exec<Row & Record<string, SqlStorageValue>>(
      `UPDATE tickets SET used_at = ?1 WHERE ticket_hash = ?2 AND used_at IS NULL AND expires_at > ?1
        AND EXISTS (SELECT 1 FROM connections c WHERE c.id = connection_id AND c.auth_kind = 'oauth' AND c.generation = tickets.generation)
        AND (tickets.purpose <> 'reconnect' OR EXISTS (SELECT 1 FROM grant_meta g JOIN profile_connections pc ON pc.profile_id = g.profile_id AND pc.connection_id = tickets.connection_id
          WHERE g.grant_id = tickets.grant_id AND ${grantLiveSql("g", "?1")}))
        RETURNING *`,
      now,
      hash,
    )
    .toArray();
  return row ? fromRow(row) : null;
}

/** What a passkey assertion on the ticket page is good for: this ticket, for this connection and generation. */
export const ticketBinding = (ticket: Ticket): Promise<string> =>
  sha256Hex(JSON.stringify([ticket.hash, ticket.purpose, ticket.connectionId, ticket.generation, ticket.grantId]));
