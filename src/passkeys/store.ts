/** Passkeys, the one-time setup marker and one-use challenges in the object's SQLite. */
const CHALLENGE_MS = 5 * 60_000;

export interface Passkey {
  id: string;
  publicKey: Uint8Array<ArrayBuffer>;
  counter: number;
  transports: string[];
  backedUp: boolean;
}

export type Purpose = "setup" | "signin" | "add" | "cli" | "consent";

/** True for good once setup was consumed or any passkey exists, also after a partial restore. */
export const setupClosed = (sql: SqlStorage): boolean =>
  sql.exec<{ closed: number }>("SELECT EXISTS (SELECT 1 FROM setup) OR EXISTS (SELECT 1 FROM passkeys) AS closed").one()
    .closed === 1;

export function insertPasskey(sql: SqlStorage, passkey: Passkey, now = Date.now()): void {
  sql.exec(
    "INSERT INTO passkeys (cred_id, public_key, counter, transports, backed_up, label, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    passkey.id,
    passkey.publicKey,
    passkey.counter,
    JSON.stringify(passkey.transports),
    passkey.backedUp ? 1 : 0,
    `Passkey added ${new Date(now).toISOString().slice(0, 10)}`,
    now,
  );
}

/** Stores the first passkey, once: false when another completion got there first. */
export function completeSetup(storage: DurableObjectStorage, passkey: Passkey, now = Date.now()): boolean {
  return storage.transactionSync(() => {
    if (setupClosed(storage.sql)) return false;
    insertPasskey(storage.sql, passkey, now);
    storage.sql.exec("INSERT INTO setup (id, consumed_at) VALUES (1, ?)", now);
    storage.sql.exec("DELETE FROM challenges WHERE purpose = 'setup'");
    return true;
  });
}

type PasskeyRow = {
  cred_id: string;
  public_key: ArrayBuffer;
  counter: number;
  transports: string;
  backed_up: number;
  label: string;
};

const fromRow = (row: PasskeyRow): Passkey & { label: string } => ({
  id: row.cred_id,
  publicKey: new Uint8Array(row.public_key),
  counter: row.counter,
  transports: JSON.parse(row.transports) as string[],
  backedUp: row.backed_up === 1,
  label: row.label,
});

export const listPasskeys = (sql: SqlStorage) =>
  sql.exec<PasskeyRow>("SELECT * FROM passkeys ORDER BY created_at").toArray().map(fromRow);

export function findPasskey(sql: SqlStorage, id: string): Passkey | null {
  const [row] = sql.exec<PasskeyRow>("SELECT * FROM passkeys WHERE cred_id = ?", id).toArray();
  return row ? fromRow(row) : null;
}

export function recordUse(sql: SqlStorage, id: string, counter: number, backedUp: boolean, now = Date.now()): void {
  sql.exec(
    "UPDATE passkeys SET counter = ?, backed_up = ?, last_used_at = ? WHERE cred_id = ?",
    counter,
    backedUp ? 1 : 0,
    now,
    id,
  );
}

/** Keeps one pending challenge per purpose and cookie. */
export function putChallenge(
  sql: SqlStorage,
  purpose: Purpose,
  challenge: string,
  cookieHash: string,
  now = Date.now(),
): void {
  sql.exec("DELETE FROM challenges WHERE expires_at <= ? OR (purpose = ? AND bound_cookie_hash = ?)", now, purpose, cookieHash);
  sql.exec(
    "INSERT INTO challenges (id, purpose, challenge, bound_cookie_hash, expires_at) VALUES (?, ?, ?, ?, ?)",
    crypto.randomUUID(),
    purpose,
    challenge,
    cookieHash,
    now + CHALLENGE_MS,
  );
}

/** Reads and deletes in one statement: a challenge answers once, whether or not the answer is good. */
export function takeChallenge(sql: SqlStorage, purpose: Purpose, cookieHash: string, now = Date.now()): string | null {
  const [row] = sql
    .exec<{ challenge: string; expires_at: number }>(
      "DELETE FROM challenges WHERE purpose = ? AND bound_cookie_hash = ? RETURNING challenge, expires_at",
      purpose,
      cookieHash,
    )
    .toArray();
  return row && row.expires_at > now ? row.challenge : null;
}
