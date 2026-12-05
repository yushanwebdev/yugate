/**
 * The `OAUTH_KV` binding of workers-oauth-provider, over the object's synchronous SQLite
 * (ADR-0001). Only what the library calls: get, put, list, delete.
 */
const MAX_LIST_LIMIT = 1000;

export interface PutOptions {
  /** Absolute expiry, seconds since the epoch. */
  expiration?: number;
  /** Relative expiry, seconds. */
  expirationTtl?: number;
  metadata?: unknown;
}

export interface ListOptions {
  prefix?: string;
  limit?: number;
  cursor?: string;
}

export interface ListKey {
  name: string;
  expiration?: number;
  metadata?: unknown;
}

export class SqliteKV {
  constructor(
    private readonly sql: SqlStorage,
    private readonly now: () => number = () => Math.floor(Date.now() / 1000),
  ) {}

  async get(key: string, options?: string | { type?: string }): Promise<unknown> {
    const type = typeof options === "string" ? options : (options?.type ?? "text");
    if (type !== "text" && type !== "json") throw new TypeError(`unsupported KV read type: ${type}`);
    const [row] = this.sql
      .exec<{ v: string }>("SELECT v FROM oauth_kv WHERE k = ? AND (exp IS NULL OR exp > ?)", key, this.now())
      .toArray();
    if (!row) return null;
    return type === "json" ? (JSON.parse(row.v) as unknown) : row.v;
  }

  async put(key: string, value: string, options: PutOptions = {}): Promise<void> {
    if (typeof value !== "string") throw new TypeError("unsupported KV value type");
    const expiration =
      options.expiration ?? (options.expirationTtl === undefined ? null : this.now() + options.expirationTtl);
    this.sql.exec(
      "INSERT OR REPLACE INTO oauth_kv (k, v, exp, meta) VALUES (?, ?, ?, ?)",
      key,
      value,
      expiration,
      options.metadata === undefined ? null : JSON.stringify(options.metadata),
    );
  }

  /** Keys in byte order; the cursor is the last name of the page before. */
  async list(
    options: ListOptions = {},
  ): Promise<{ keys: ListKey[]; list_complete: boolean; cursor?: string }> {
    const prefix = options.prefix ?? "";
    const limit = Math.min(options.limit ?? MAX_LIST_LIMIT, MAX_LIST_LIMIT);
    const rows = this.sql
      .exec<{ k: string; exp: number | null; meta: string | null }>(
        `SELECT k, exp, meta FROM oauth_kv
          WHERE k >= ? AND k < ? AND k > ? AND (exp IS NULL OR exp > ?)
          ORDER BY k LIMIT ?`,
        prefix,
        `${prefix}\u{10FFFF}`,
        options.cursor ?? "",
        this.now(),
        limit + 1,
      )
      .toArray();
    const keys = rows.slice(0, limit).map((row) => {
      const key: ListKey = { name: row.k };
      if (row.exp !== null) key.expiration = row.exp;
      if (row.meta !== null) key.metadata = JSON.parse(row.meta) as unknown;
      return key;
    });
    const cursor = rows.length > limit ? keys.at(-1)?.name : undefined;
    return cursor === undefined ? { keys, list_complete: true } : { keys, list_complete: false, cursor };
  }

  async delete(key: string): Promise<void> {
    this.sql.exec("DELETE FROM oauth_kv WHERE k = ?", key);
  }
}
