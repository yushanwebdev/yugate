/** Consent pages waiting for an answer, and their one-use passkey challenges. */
import type { AuthRequest } from "@cloudflare/workers-oauth-provider";
import { sha256Hex } from "../passkeys/session";
import type { Purpose } from "../passkeys/store";
import type { Registration } from "./grants";

/** As long as the library keeps its consent transaction. */
const CONSENT_MS = 10 * 60_000;
const CHALLENGE_MS = 5 * 60_000;
const PURPOSE: Purpose = "consent";

export interface PendingConsent {
  request: AuthRequest;
  /** The name the page showed. */
  clientName: string;
  registration: Registration;
}

export function saveConsent(sql: SqlStorage, handleHash: string, consent: PendingConsent, now = Date.now()): void {
  sql.exec("DELETE FROM consents WHERE expires_at <= ?", now);
  sql.exec(
    "INSERT INTO consents (handle_hash, auth_request, client_name, registration, expires_at) VALUES (?, ?, ?, ?, ?)",
    handleHash,
    JSON.stringify(consent.request),
    consent.clientName,
    consent.registration,
    now + CONSENT_MS,
  );
}

export function findConsent(sql: SqlStorage, handleHash: string, now = Date.now()): PendingConsent | null {
  const [row] = sql
    .exec<{ auth_request: string; client_name: string; registration: Registration }>(
      "SELECT auth_request, client_name, registration FROM consents WHERE handle_hash = ? AND expires_at > ?",
      handleHash,
      now,
    )
    .toArray();
  return row
    ? {
        request: JSON.parse(row.auth_request) as AuthRequest,
        clientName: row.client_name,
        registration: row.registration,
      }
    : null;
}

export const deleteConsent = (sql: SqlStorage, handleHash: string): void =>
  void sql.exec("DELETE FROM consents WHERE handle_hash = ?", handleHash);

export interface Choice {
  profileId: string;
  revoke: string[];
}

/** Everything an approval approves: a passkey assertion is good for exactly this (ADR-0003). */
export const bindingHash = (handle: string, request: AuthRequest, choice: Choice): Promise<string> =>
  sha256Hex(
    JSON.stringify([
      handle,
      choice.profileId,
      request.clientId,
      request.redirectUri,
      request.resource,
      request.codeChallenge,
      [...choice.revoke].sort(),
    ]),
  );

/** One pending challenge per consent. */
export function putConsentChallenge(
  sql: SqlStorage,
  handleHash: string,
  challenge: string,
  binding: string,
  now = Date.now(),
): void {
  sql.exec(
    "DELETE FROM challenges WHERE expires_at <= ? OR (purpose = ? AND bound_cookie_hash = ?)",
    now,
    PURPOSE,
    handleHash,
  );
  sql.exec(
    `INSERT INTO challenges (id, purpose, challenge, binding_hash, bound_cookie_hash, expires_at)
      VALUES (?, ?, ?, ?, ?, ?)`,
    crypto.randomUUID(),
    PURPOSE,
    challenge,
    binding,
    handleHash,
    now + CHALLENGE_MS,
  );
}

/** Reads and deletes in one statement: a challenge answers once, whether or not the answer is good. */
export function takeConsentChallenge(sql: SqlStorage, handleHash: string, now = Date.now()) {
  const [row] = sql
    .exec<{ challenge: string; binding_hash: string; expires_at: number }>(
      "DELETE FROM challenges WHERE purpose = ? AND bound_cookie_hash = ? RETURNING challenge, binding_hash, expires_at",
      PURPOSE,
      handleHash,
    )
    .toArray();
  return row && row.expires_at > now ? { challenge: row.challenge, binding: row.binding_hash } : null;
}
