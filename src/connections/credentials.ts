/** One row per (connection, kind), sealed as in ADR-0004. Decrypted only here, only in the object. */
import { CURRENT_KEK_ID, open, seal, type CredentialKind, type KekSource, type Sealed } from "../crypto/envelope";

export function insertCredential(
  sql: SqlStorage,
  connectionId: string,
  kind: CredentialKind,
  sealed: Sealed,
  now = Date.now(),
  expiresAt: number | null = null,
): void {
  sql.exec(
    "INSERT OR REPLACE INTO credentials (connection_id, kind, generation, kek_id, dek_iv, wrapped_dek, iv, ciphertext, expires_at, updated_at) SELECT id, ?, generation, ?, ?, ?, ?, ?, ?, ? FROM connections WHERE id = ?",
    kind,
    sealed.kekId,
    sealed.dekIv,
    sealed.wrappedDek,
    sealed.iv,
    sealed.ciphertext,
    expiresAt,
    now,
    connectionId,
  );
}

export const sealCredential = (
  keks: KekSource,
  connectionId: string,
  kind: CredentialKind,
  value: string,
): Promise<Sealed> => seal(keks, CURRENT_KEK_ID, connectionId, kind, value);

export async function putCredential(
  sql: SqlStorage,
  keks: KekSource,
  connectionId: string,
  kind: CredentialKind,
  value: string,
): Promise<void> {
  insertCredential(sql, connectionId, kind, await sealCredential(keks, connectionId, kind, value));
}

type Row = { kek_id: string; dek_iv: ArrayBuffer; wrapped_dek: ArrayBuffer; iv: ArrayBuffer; ciphertext: ArrayBuffer };

/** The plaintext, or null when there is none. Throws `KekMissing`, naming the key ID. */
export async function readCredential(
  sql: SqlStorage,
  keks: KekSource,
  connectionId: string,
  kind: CredentialKind,
): Promise<string | null> {
  const [row] = sql
    .exec<Row>(
      "SELECT kek_id, dek_iv, wrapped_dek, iv, ciphertext FROM credentials WHERE connection_id = ? AND kind = ?",
      connectionId,
      kind,
    )
    .toArray();
  if (!row) return null;
  return open(keks, connectionId, kind, {
    kekId: row.kek_id,
    dekIv: new Uint8Array(row.dek_iv),
    wrappedDek: new Uint8Array(row.wrapped_dek),
    iv: new Uint8Array(row.iv),
    ciphertext: new Uint8Array(row.ciphertext),
  });
}
