/**
 * A connection's tool catalog (criterion 8, ADR-0007): fetched from the upstream, served from memory
 * for the upstream's `ttlMs` (60 s when it gives none), kept in `tool_catalog` with sticky exposed
 * names, and served from there for up to 24 hours when the upstream fails (redacted again with the
 * connection's current credentials: stored rows are not trusted); after that the connection is left
 * out and the failure is logged.
 */
import type { KekSource } from "../crypto/envelope";
import { readCredential } from "../connections/credentials";
import { forms, redact } from "../connections/redact";
import { log, logError } from "../log/logger";
import { profileConnections, type ConnectionInfo } from "./connections";
import { KINDS } from "./credentials";
import { exposeDefinition, type ExposedTool } from "./definition";
import { assignNames } from "./names";
import { clientFor, dropClient, scopes, type Scope, type UpstreamDeps } from "./upstream";
import type { CatalogEntry } from "./state";

const DEFAULT_TTL_MS = 60_000;
const MAX_TTL_MS = 24 * 60 * 60_000;
/** How long the last good catalog is served when the upstream fails. */
export const STALE_MS = 24 * 60 * 60_000;
/** After a failure the upstream is left alone this long. */
const RETRY_MS = 10_000;
/** The stored rows are stamped at most this often, to spare row writes. */
const STAMP_EVERY_MS = 60 * 60_000;
const FETCH_TIMEOUT_MS = 10_000;

export interface CatalogDeps extends UpstreamDeps {
  storage: DurableObjectStorage;
  now?: () => number;
}

interface StoredRow {
  upstream_name: string;
  exposed_name: string;
  definition_json: string;
  fetched_at: number;
}

const sha256Hex = async (text: string) =>
  [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)))]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

const stored = (sql: SqlStorage, connectionId: string): StoredRow[] =>
  sql
    .exec<StoredRow & Record<string, SqlStorageValue>>(
      "SELECT upstream_name, exposed_name, definition_json, fetched_at FROM tool_catalog WHERE connection_id = ?",
      connectionId,
    )
    .toArray();

/** True when `text` holds any of the secrets in a form criterion 9 names. */
const holdsSecret = (text: string, needles: string[]) => needles.some((needle) => text.includes(needle));

const byName = (a: ExposedTool, b: ExposedTool) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0);

/** Every credential the connection holds, read from storage; null when one cannot be opened (its key is gone). */
async function heldSecrets({ storage, keks }: CatalogDeps, connection: ConnectionInfo): Promise<string[] | null> {
  const secrets: string[] = [];
  try {
    for (const kind of KINDS) {
      const value = await readCredential(storage.sql, keks, connection.id, kind);
      if (value) secrets.push(value);
    }
  } catch {
    return null;
  }
  return secrets;
}

/**
 * The last good catalog from storage, if it is under 24 hours old. Stored rows are not trusted: each is
 * redacted again with the connection's credentials as they are now, in every form, and one whose name holds
 * a credential, or that still holds one after that, is left out. When the credentials cannot be read there is
 * nothing to redact with, and nothing stale is served.
 */
async function lastGood(deps: CatalogDeps, connection: ConnectionInfo, now: number): Promise<CatalogEntry | null> {
  const rows = stored(deps.storage.sql, connection.id);
  if (!rows.length || Math.max(...rows.map((r) => r.fetched_at)) < now - STALE_MS) return null;
  const secrets = await heldSecrets(deps, connection);
  if (secrets === null) return null;
  const needles = [...new Set(secrets.filter(Boolean).flatMap(forms))];
  const tools: ExposedTool[] = [];
  for (const row of rows) {
    let tool: ExposedTool;
    try {
      tool = JSON.parse(row.definition_json) as ExposedTool;
    } catch {
      continue;
    }
    if (typeof tool?.name !== "string" || holdsSecret(tool.name, needles) || holdsSecret(row.exposed_name, needles)) continue;
    const clean = redact(tool, secrets);
    if (holdsSecret(JSON.stringify(clean), needles)) continue;
    tools.push(clean);
  }
  return { generation: connection.generation, expiresAt: now + RETRY_MS, stale: true, tools: tools.sort(byName) };
}

async function fetchFresh(deps: CatalogDeps, connection: ConnectionInfo, now: number): Promise<CatalogEntry> {
  const { state, storage } = deps;
  const sql = storage.sql;
  const acquired = await state.credentials.acquire({ sql, keks: deps.keks }, connection);
  const scope: Scope = { kind: "catalog", connection, acquired, refused: false, upstreamMs: { value: 0 } };
  const result = await scopes.run(scope, async () => {
    const client = await clientFor(deps, connection);
    return client.listTools(undefined, { cacheMode: "bypass", timeout: FETCH_TIMEOUT_MS });
  });
  const ttl = (result as { ttlMs?: unknown }).ttlMs;
  const ttlMs = typeof ttl === "number" && Number.isFinite(ttl) && ttl >= 0 ? Math.min(ttl, MAX_TTL_MS) : DEFAULT_TTL_MS;

  // The scope's secrets, not the first credential's: a refresh during the fetch added its successor.
  const secrets = scope.acquired.secrets;
  const needles = [...new Set(secrets.filter(Boolean).flatMap(forms))];
  let leaked = 0;
  const upstream = new Map<string, unknown>();
  for (const tool of result.tools as unknown[]) {
    const name = (tool as { name?: unknown } | null)?.name;
    if (typeof name !== "string" || name.length === 0 || name.length > 256 || upstream.has(name)) continue;
    // A name is stored and served as it is, so one that holds a credential is left out.
    if (holdsSecret(name, needles)) leaked++;
    else upstream.set(name, tool);
  }
  const existing = new Map(stored(sql, connection.id).map((r) => [r.upstream_name, r.exposed_name]));
  const names = await assignNames(connection.label, [...upstream.keys()], existing);
  const before = new Map(stored(sql, connection.id).map((r) => [r.upstream_name, r.definition_json]));
  const tools: ExposedTool[] = [];
  const writes: Array<[string, string, string, string]> = [];
  for (const [name, definition] of upstream) {
    const exposedName = names.get(name) as string;
    if (holdsSecret(exposedName, needles)) {
      leaked++;
      continue;
    }
    const exposed = exposeDefinition(connection.label, exposedName, definition, secrets);
    if (!exposed) continue;
    tools.push(exposed);
    const json = JSON.stringify(exposed);
    if (before.get(name) !== json || existing.get(name) !== exposedName) writes.push([name, exposedName, json, await sha256Hex(json)]);
  }
  tools.sort(byName);
  // Metadata only: which connection, by id (a label can equal a credential), never the name.
  if (leaked) log("upstream", { code: "tool_name_secret", connectionId: connection.id });

  const kept = new Set(tools.map((t) => t.name));
  const lastStamp = deps.state.stamped.get(connection.id) ?? 0;
  storage.transactionSync(() => {
    // Tools the upstream no longer lists give their names back.
    for (const [name, exposedName] of existing) {
      if (!upstream.has(name) || !kept.has(exposedName)) {
        sql.exec("DELETE FROM tool_catalog WHERE connection_id = ? AND upstream_name = ?", connection.id, name);
      }
    }
    for (const [name, exposedName, json, hash] of writes) {
      sql.exec(
        "INSERT OR REPLACE INTO tool_catalog (connection_id, upstream_name, exposed_name, definition_json, definition_sha256, fetched_at) VALUES (?, ?, ?, ?, ?, ?)",
        connection.id, name, exposedName, json, hash, now,
      );
    }
    if (now - lastStamp >= STAMP_EVERY_MS || writes.length) {
      sql.exec("UPDATE tool_catalog SET fetched_at = ? WHERE connection_id = ?", now, connection.id);
      deps.state.stamped.set(connection.id, now);
    }
  });
  return { generation: connection.generation, expiresAt: now + ttlMs, stale: false, tools };
}

/**
 * The connection's catalog, or null when there is none to serve: the upstream failed and nothing
 * under 24 hours old is stored. Concurrent callers share one fetch; cold fetches wait for one of 4 slots.
 */
export async function ensureCatalog(deps: CatalogDeps, connection: ConnectionInfo): Promise<CatalogEntry | null> {
  const { state } = deps;
  const now = (deps.now ?? Date.now)();
  const held = state.catalogs.get(connection.id);
  if (held && held.generation === connection.generation && now < held.expiresAt) return held;
  const running = state.fetching.get(connection.id);
  if (running) return running;
  const work = state.coldFetches
    .run(async () => {
      try {
        const entry = await fetchFresh(deps, connection, now);
        state.catalogs.set(connection.id, entry);
        return entry;
      } catch (error) {
        // The upstream's own message may carry anything: only the class is logged.
        logError(error, { code: "catalog_failed" });
        dropClient(deps, connection);
        const entry = await lastGood(deps, connection, now);
        // With nothing to serve, the connection is left out and not asked again for a few seconds.
        state.catalogs.set(connection.id, entry ?? { generation: connection.generation, expiresAt: now + RETRY_MS, stale: true, tools: [] });
        return entry;
      }
    })
    .finally(() => state.fetching.delete(connection.id));
  state.fetching.set(connection.id, work);
  return work;
}

/**
 * The upstream's tool list as it is now, for a decision that binds the owner to what was shown (the
 * confirmation of an OAuth connection, review round 3, R3-1). It never reads the in-memory entry, never joins a
 * fetch another caller began (it may have started before a change), and never falls back to stored rows: when
 * the upstream cannot be listed it throws. A success becomes the cached entry, so a harness sees what the
 * owner saw.
 */
export async function freshCatalog(deps: CatalogDeps, connection: ConnectionInfo): Promise<CatalogEntry> {
  const now = (deps.now ?? Date.now)();
  return deps.state.coldFetches.run(async () => {
    try {
      const entry = await fetchFresh(deps, connection, now);
      deps.state.catalogs.set(connection.id, entry);
      return entry;
    } catch (error) {
      dropClient(deps, connection);
      throw error;
    }
  });
}

export interface FoundTool {
  connection: ConnectionInfo;
  upstreamName: string;
}

/**
 * The tool a harness named, looked up in the tool lists of its profile's connections and never
 * parsed: from what is stored, and, when the name is not there, after bringing every catalog of the
 * profile up to date.
 */
export async function findTool(
  deps: CatalogDeps,
  profileId: string,
  exposedName: string,
): Promise<FoundTool | null> {
  const sql = deps.storage.sql;
  const now = (deps.now ?? Date.now)();
  const look = (): FoundTool | null => {
    const [row] = sql
      .exec<{ upstream_name: string; connection_id: string }>(
        `SELECT t.upstream_name, t.connection_id FROM tool_catalog t
          JOIN profile_connections pc ON pc.connection_id = t.connection_id
          WHERE pc.profile_id = ? AND t.exposed_name = ? AND t.fetched_at >= ?`,
        profileId,
        exposedName,
        now - STALE_MS,
      )
      .toArray();
    if (!row) return null;
    const connection = profileConnections(sql, profileId).find((c) => c.id === row.connection_id);
    return connection ? { connection, upstreamName: row.upstream_name } : null;
  };
  const found = look();
  if (found) return found;
  for (const connection of profileConnections(sql, profileId)) await ensureCatalog(deps, connection);
  return look();
}

export type { KekSource };
