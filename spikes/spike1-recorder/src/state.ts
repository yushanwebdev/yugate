// All spike state and logic in one SQLite Durable Object. One instance serves
// every request, which also gives a single, ordered timeline for races
// (two client instances refreshing at once).
//
// Leniency: the spike validates enough to behave like the real gateway, but
// records rather than refuses where refusing would hide what a client does
// (for example a missing PKCE method). Every such case lands in `notes`.

import { DurableObject } from "cloudflare:workers";
import { consentPage, errorPage } from "./consent";
import { handleMcp, type McpPath } from "./mcp";
import {
  ACCESS_TOKEN_TTL_S,
  CIMD_MAX_BYTES,
  CODE_TTL_S,
  type Env,
  PENDING_TTL_S,
  RECORD_BODY_MAX,
  Sealer,
  json,
  now,
  peekJwt,
  randomToken,
  sha256b64url,
  sleep,
} from "./util";

export type Notes = Record<string, unknown>;

const SECRET_FORM_FIELDS = ["code", "refresh_token", "code_verifier", "client_secret", "token"];
const SECRET_HEADERS = ["authorization", "cf-access-jwt-assertion", "cookie"];
const FAULT_KINDS = ["drop", "delay", "503"] as const;
type Fault = (typeof FAULT_KINDS)[number];

export interface GrantContext {
  familyId: string;
  clientId: string;
  profile: string;
  resource: string | null;
  bigList: boolean;
}

export class SpikeState extends DurableObject<Env> {
  private sql: SqlStorage;
  private sealer: Sealer;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sealer = new Sealer(env.SPIKE_KEY);
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS clients (client_id TEXT PRIMARY KEY, kind TEXT, redirect_uris TEXT, metadata TEXT, created_at INTEGER);
      CREATE TABLE IF NOT EXISTS pending (id TEXT PRIMARY KEY, params TEXT, client_id TEXT, created_at INTEGER, used INTEGER DEFAULT 0);
      CREATE TABLE IF NOT EXISTS codes (hash TEXT PRIMARY KEY, client_id TEXT, redirect_uri TEXT, challenge TEXT, method TEXT, resource TEXT, scope TEXT, profile TEXT, created_at INTEGER, used INTEGER DEFAULT 0, family_id TEXT);
      CREATE TABLE IF NOT EXISTS families (id TEXT PRIMARY KEY, client_id TEXT, profile TEXT, resource TEXT, created_at INTEGER, revoked INTEGER DEFAULT 0, revoked_reason TEXT, big_list INTEGER DEFAULT 0);
      CREATE TABLE IF NOT EXISTS refresh_tokens (hash TEXT PRIMARY KEY, family_id TEXT, seq INTEGER, created_at INTEGER, presented_at INTEGER, superseded_at INTEGER, window_used INTEGER DEFAULT 0);
      CREATE TABLE IF NOT EXISTS access_tokens (hash TEXT PRIMARY KEY, family_id TEXT, resource TEXT, expires_at INTEGER);
      CREATE TABLE IF NOT EXISTS refresh_counters (client_id TEXT PRIMARY KEY, n INTEGER);
      CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, value TEXT);
      CREATE TABLE IF NOT EXISTS recordings (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, duration_ms INTEGER,
        method TEXT, path TEXT, query TEXT, req_headers TEXT, req_body TEXT,
        status INTEGER, resp_headers TEXT, resp_body TEXT,
        client_id TEXT, family_id TEXT, notes TEXT);
    `);
  }

  // ---------------------------------------------------------------- entry

  override async fetch(req: Request): Promise<Response> {
    const started = now();
    const url = new URL(req.url);
    const notes: Notes = {};
    const reqBodyText = req.method === "GET" || req.method === "HEAD" ? "" : await req.clone().text();
    let resp: Response;
    try {
      resp = await this.route(req, url, notes);
    } catch (e) {
      notes.exception = String(e instanceof Error ? (e.stack ?? e.message) : e);
      resp = json({ error: "server_error" }, 500);
    }
    // The export endpoints are not recorded, or reading the log would grow it forever.
    if (url.pathname.startsWith("/_spike/")) return resp;
    const recorded = await this.recordable(resp, notes);
    await this.record(req, url, reqBodyText, recorded, notes, started);
    return resp;
  }

  private async route(req: Request, url: URL, notes: Notes): Promise<Response> {
    const p = url.pathname;
    const origin = this.env.PUBLIC_ORIGIN;

    if (p.startsWith("/_spike/")) return this.admin(req, url);

    if (req.method === "GET" && p.startsWith("/.well-known/oauth-protected-resource")) {
      const suffix = p.slice("/.well-known/oauth-protected-resource".length);
      const known = ["", "/mcp", "/mcp-modern", "/mcp-legacy"];
      if (!known.includes(suffix)) return json({ error: "not_found" }, 404);
      notes.prm_variant = suffix === "" ? "root" : "path-inserted";
      return json({
        // Root returns the /mcp document (deviation D6).
        resource: `${origin}${suffix === "" ? "/mcp" : suffix}`,
        authorization_servers: [origin],
        scopes_supported: ["mcp"],
        bearer_methods_supported: ["header"],
      });
    }

    if (req.method === "GET" && p === "/.well-known/oauth-authorization-server") {
      return json({
        issuer: origin,
        authorization_endpoint: `${origin}/authorize`,
        token_endpoint: `${origin}/token`,
        registration_endpoint: `${origin}/register`,
        revocation_endpoint: `${origin}/revoke`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["none"],
        scopes_supported: ["mcp"],
        client_id_metadata_document_supported: true,
        authorization_response_iss_parameter_supported: true,
      });
    }

    if (p === "/authorize" && req.method === "GET") return this.authorize(req, url, notes);
    if (p === "/authorize/consent" && req.method === "POST") return this.consent(req, notes);
    if (p === "/token" && req.method === "POST") return this.token(req, notes);
    if (p === "/register" && req.method === "POST") return this.register(req, notes);
    if (p === "/revoke" && req.method === "POST") return this.revoke(req, notes);

    if (p === "/mcp" || p === "/mcp-modern" || p === "/mcp-legacy") {
      return handleMcp(req, p as McpPath, notes, this);
    }

    notes.unknown_path = true;
    return json({ error: "not_found" }, 404);
  }

  // ----------------------------------------------------------- authorize

  private accessCheck(req: Request, notes: Notes): Response | null {
    const jwt = req.headers.get("cf-access-jwt-assertion");
    const claims = peekJwt(jwt);
    notes.access = jwt ? { present: true, email: claims?.email ?? null, aud: claims?.aud ?? null } : { present: false };
    if (this.env.REQUIRE_ACCESS === "true" && !jwt) {
      return errorPage("This page must be reached through Cloudflare Access.", 403);
    }
    return null;
  }

  private async authorize(req: Request, url: URL, notes: Notes): Promise<Response> {
    const denied = this.accessCheck(req, notes);
    if (denied) return denied;

    const q = Object.fromEntries(url.searchParams);
    const clientId = q.client_id ?? "";
    const redirectUri = q.redirect_uri ?? "";
    notes.client_id = clientId;
    notes.authorize = {
      response_type: q.response_type ?? null,
      has_state: "state" in q,
      code_challenge_method: q.code_challenge_method ?? null,
      has_code_challenge: "code_challenge" in q,
      challenge_len: q.code_challenge?.length ?? null,
      resource: url.searchParams.getAll("resource"),
      scope: q.scope ?? null,
      redirect_scheme: redirectUri.split(":")[0] ?? null,
    };

    if (!clientId || !redirectUri) return errorPage("client_id and redirect_uri are required");

    const client = await this.resolveClient(clientId, notes);
    notes.client_kind = client.kind;
    if (client.redirectUris && !client.redirectUris.includes(redirectUri)) {
      // Loopback port exception (OAuth 2.1 draft-13 §8.4.2): record whether it would apply.
      const loopbackMatch = client.redirectUris.some((r) => sameExceptLoopbackPort(r, redirectUri));
      notes.redirect_mismatch = { registered: client.redirectUris, loopback_port_exception: loopbackMatch };
      if (!loopbackMatch) return errorPage("redirect_uri does not match the client's registered redirect URIs");
    }
    if (q.response_type !== "code") return redirectError(redirectUri, q.state, "unsupported_response_type", this.env.PUBLIC_ORIGIN);
    if (q.code_challenge_method && q.code_challenge_method !== "S256") {
      return redirectError(redirectUri, q.state, "invalid_request", this.env.PUBLIC_ORIGIN);
    }
    // Lenient: a missing challenge or method is recorded, not refused.
    if (!q.code_challenge || !q.code_challenge_method) notes.pkce_missing_or_partial = true;

    const id = randomToken(16);
    this.sql.exec(
      "INSERT INTO pending (id, params, client_id, created_at) VALUES (?, ?, ?, ?)",
      id,
      JSON.stringify({ ...q, resource_all: url.searchParams.getAll("resource") }),
      clientId,
      now(),
    );
    return consentPage({
      requestId: id,
      clientId,
      clientKind: client.kind,
      redirectUri,
      scope: q.scope ?? "",
      nonce: randomToken(12),
    });
  }

  private async resolveClient(
    clientId: string,
    notes: Notes,
  ): Promise<{ kind: "cimd" | "dcr" | "static"; redirectUris: string[] | null }> {
    const row = this.sql.exec("SELECT kind, redirect_uris FROM clients WHERE client_id = ?", clientId).toArray()[0];
    if (row && row.kind === "dcr") return { kind: "dcr", redirectUris: JSON.parse(String(row.redirect_uris)) };

    if (/^https:\/\//.test(clientId)) {
      // CIMD: fetched every time (errors are not cached), 5 KB cap.
      try {
        const res = await fetch(clientId, { redirect: "manual", headers: { accept: "application/json" } });
        const body = await readCapped(res, CIMD_MAX_BYTES);
        notes.cimd = { status: res.status, bytes: body.length, content_type: res.headers.get("content-type") };
        if (res.status === 200 && body.length <= CIMD_MAX_BYTES) {
          const doc = JSON.parse(body) as Record<string, unknown>;
          (notes.cimd as Record<string, unknown>).document = doc;
          (notes.cimd as Record<string, unknown>).client_id_matches = doc.client_id === clientId;
          this.sql.exec(
            "INSERT OR REPLACE INTO clients (client_id, kind, redirect_uris, metadata, created_at) VALUES (?, 'cimd', ?, ?, ?)",
            clientId,
            JSON.stringify(doc.redirect_uris ?? []),
            body,
            now(),
          );
          return { kind: "cimd", redirectUris: Array.isArray(doc.redirect_uris) ? (doc.redirect_uris as string[]) : [] };
        }
      } catch (e) {
        notes.cimd_error = String(e);
      }
    }
    // A static client id we have never seen: allowed in the spike, recorded.
    notes.static_client = true;
    return { kind: "static", redirectUris: null };
  }

  private async consent(req: Request, notes: Notes): Promise<Response> {
    const denied = this.accessCheck(req, notes);
    if (denied) return denied;
    const form = await req.formData();
    const id = String(form.get("request_id") ?? "");
    const profile = String(form.get("profile") ?? "");
    const decision = String(form.get("decision") ?? "");
    notes.consent = { profile, decision };

    // Single use: one conditional update that must change exactly one row.
    const changed = this.sql.exec(
      "UPDATE pending SET used = 1 WHERE id = ? AND used = 0 AND created_at > ?",
      id,
      now() - PENDING_TTL_S * 1000,
    ).rowsWritten;
    if (changed !== 1) return errorPage("This consent request is unknown, expired or already used.");
    const row = this.sql.exec("SELECT params, client_id FROM pending WHERE id = ?", id).one();
    const q = JSON.parse(String(row.params)) as Record<string, string> & { resource_all: string[] };
    notes.client_id = row.client_id;

    if (decision !== "approve") return redirectError(q.redirect_uri!, q.state, "access_denied", this.env.PUBLIC_ORIGIN);
    if (profile !== "test" && profile !== "read-only") return errorPage("Choose a profile.");

    const code = randomToken(32);
    this.sql.exec(
      "INSERT INTO codes (hash, client_id, redirect_uri, challenge, method, resource, scope, profile, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
      await sha256b64url(code),
      String(row.client_id),
      q.redirect_uri ?? "",
      q.code_challenge ?? null,
      q.code_challenge_method ?? null,
      q.resource_all[0] ?? null,
      q.scope ?? null,
      profile,
      now(),
    );
    const to = new URL(q.redirect_uri!);
    to.searchParams.set("code", code);
    if (q.state !== undefined) to.searchParams.set("state", q.state);
    to.searchParams.set("iss", this.env.PUBLIC_ORIGIN);
    return new Response(null, { status: 302, headers: { location: to.toString(), "cache-control": "no-store" } });
  }

  // --------------------------------------------------------------- token

  private async token(req: Request, notes: Notes): Promise<Response> {
    const form = await req.formData();
    const f = (k: string) => (form.get(k) === null ? null : String(form.get(k)));
    const grant = f("grant_type");
    notes.grant_type = grant;
    notes.client_id = f("client_id");
    notes.token_request = {
      resource: form.getAll("resource").map(String),
      scope: f("scope"),
      has_client_secret: form.has("client_secret"),
      basic_auth: (req.headers.get("authorization") ?? "").toLowerCase().startsWith("basic "),
    };
    if (grant === "authorization_code") return this.redeemCode(f, notes);
    if (grant === "refresh_token") return this.refresh(f, notes);
    return json({ error: "unsupported_grant_type" }, 400);
  }

  private async redeemCode(f: (k: string) => string | null, notes: Notes): Promise<Response> {
    const code = f("code") ?? "";
    const hash = await sha256b64url(code);
    const changed = this.sql.exec(
      "UPDATE codes SET used = 1 WHERE hash = ? AND used = 0 AND created_at > ?",
      hash,
      now() - CODE_TTL_S * 1000,
    ).rowsWritten;
    const row = this.sql.exec("SELECT * FROM codes WHERE hash = ?", hash).toArray()[0];
    if (changed !== 1 || !row) {
      if (row?.family_id) this.revokeFamily(String(row.family_id), "code_reuse");
      notes.code_result = row ? "reused_or_expired" : "unknown";
      return json({ error: "invalid_grant" }, 400);
    }
    if (f("client_id") !== row.client_id || f("redirect_uri") !== row.redirect_uri) {
      notes.code_result = "binding_mismatch";
      return json({ error: "invalid_grant" }, 400);
    }
    if (row.challenge) {
      const verifier = f("code_verifier");
      if (!verifier || (await sha256b64url(verifier)) !== row.challenge) {
        notes.code_result = verifier ? "pkce_mismatch" : "pkce_verifier_missing";
        return json({ error: "invalid_grant" }, 400);
      }
    } else if (f("code_verifier")) {
      notes.code_result_note = "verifier_without_stored_challenge";
    }
    notes.code_result = "ok";

    const familyId = randomToken(12);
    this.sql.exec(
      "INSERT INTO families (id, client_id, profile, resource, created_at) VALUES (?,?,?,?,?)",
      familyId,
      String(row.client_id),
      String(row.profile),
      row.resource === null ? null : String(row.resource),
      now(),
    );
    this.sql.exec("UPDATE codes SET family_id = ? WHERE hash = ?", familyId, hash);
    notes.family_id = familyId;
    return json(await this.issue(familyId, 1, row.resource === null ? null : String(row.resource)));
  }

  private async issue(familyId: string, seq: number, resource: string | null) {
    const access = randomToken(32);
    const refresh = randomToken(32);
    this.sql.exec(
      "INSERT INTO access_tokens (hash, family_id, resource, expires_at) VALUES (?,?,?,?)",
      await sha256b64url(access),
      familyId,
      resource,
      now() + ACCESS_TOKEN_TTL_S * 1000,
    );
    this.sql.exec(
      "INSERT INTO refresh_tokens (hash, family_id, seq, created_at) VALUES (?,?,?,?)",
      await sha256b64url(refresh),
      familyId,
      seq,
      now(),
    );
    return { access_token: access, token_type: "Bearer", expires_in: ACCESS_TOKEN_TTL_S, refresh_token: refresh, scope: "mcp" };
  }

  private async refresh(f: (k: string) => string | null, notes: Notes): Promise<Response> {
    const presented = f("refresh_token") ?? "";
    const hash = await sha256b64url(presented);
    const row = this.sql.exec("SELECT * FROM refresh_tokens WHERE hash = ?", hash).toArray()[0];
    if (!row) {
      notes.refresh_result = "unknown_token";
      return json({ error: "invalid_grant" }, 400);
    }
    const familyId = String(row.family_id);
    notes.family_id = familyId;
    const fam = this.sql.exec("SELECT * FROM families WHERE id = ?", familyId).one();
    notes.client_id = fam.client_id;
    if (fam.revoked) {
      notes.refresh_result = "family_revoked";
      return json({ error: "invalid_grant" }, 400);
    }
    const seq = Number(row.seq);
    const maxSeq = Number(this.sql.exec("SELECT MAX(seq) AS m FROM refresh_tokens WHERE family_id = ?", familyId).one().m);

    // Fault injection decides before any state change, so "503" never rotates.
    const fault = this.nextFault(String(fam.client_id));
    notes.fault = fault;
    if (fault === "503") {
      return json({ error: "temporarily_unavailable" }, 503, { "retry-after": "5" });
    }

    let body;
    if (row.superseded_at === null) {
      // Current token: rotate.
      this.sql.exec("UPDATE refresh_tokens SET presented_at = ?, superseded_at = ? WHERE hash = ?", now(), now(), hash);
      body = await this.issue(familyId, maxSeq + 1, fam.resource === null ? null : String(fam.resource));
      notes.refresh_result = "rotated";
    } else {
      const successor = this.sql
        .exec("SELECT * FROM refresh_tokens WHERE family_id = ? AND seq = ?", familyId, seq + 1)
        .toArray()[0];
      const reuse = {
        seq,
        max_seq: maxSeq,
        ms_since_superseded: now() - Number(row.superseded_at),
        successor_presented: successor ? successor.presented_at !== null : null,
      };
      notes.refresh_reuse = reuse;
      // Deviation D1: the immediately previous token is accepted once, only
      // while its successor has never been used.
      if (seq === maxSeq - 1 && successor && successor.presented_at === null && !row.window_used) {
        this.sql.exec("UPDATE refresh_tokens SET window_used = 1 WHERE hash = ?", hash);
        // The invalidated successor gets no window of its own: presenting it later is replay.
        this.sql.exec("UPDATE refresh_tokens SET superseded_at = ?, window_used = 1 WHERE hash = ?", now(), String(successor.hash));
        body = await this.issue(familyId, maxSeq + 1, fam.resource === null ? null : String(fam.resource));
        notes.refresh_result = "d1_window";
      } else {
        this.revokeFamily(familyId, "refresh_replay");
        notes.refresh_result = "replay_revoked";
        return json({ error: "invalid_grant" }, 400);
      }
    }

    if (fault === "drop") {
      // Rotation committed, response lost. Workers can't reset the TCP
      // connection, so the client sees a bodyless 502.
      return new Response(null, { status: 502 });
    }
    if (fault === "delay") await sleep(65_000);
    return json(body);
  }

  private nextFault(clientId: string): Fault | null {
    const cfg = this.config();
    if (!cfg.faults_enabled) return null;
    this.sql.exec(
      "INSERT INTO refresh_counters (client_id, n) VALUES (?, 1) ON CONFLICT(client_id) DO UPDATE SET n = n + 1",
      clientId,
    );
    const n = Number(this.sql.exec("SELECT n FROM refresh_counters WHERE client_id = ?", clientId).one().n);
    if (n % cfg.fault_every !== 0) return null;
    return FAULT_KINDS[(n / cfg.fault_every - 1) % FAULT_KINDS.length] ?? null;
  }

  private revokeFamily(id: string, reason: string) {
    this.sql.exec("UPDATE families SET revoked = 1, revoked_reason = ? WHERE id = ? AND revoked = 0", reason, id);
  }

  // ------------------------------------------------------ register/revoke

  private async register(req: Request, notes: Notes): Promise<Response> {
    let body: Record<string, unknown>;
    try {
      body = (await req.json()) as Record<string, unknown>;
    } catch {
      return json({ error: "invalid_client_metadata" }, 400);
    }
    const uris = Array.isArray(body.redirect_uris) ? (body.redirect_uris as unknown[]).map(String) : [];
    const bad = uris.filter((u) => !isHttpsOrLoopback(u));
    notes.dcr = { redirect_uris: uris, non_https_or_loopback: bad, requested_auth: body.token_endpoint_auth_method ?? null };
    if (uris.length === 0 || bad.length > 0) return json({ error: "invalid_redirect_uri" }, 400);
    const clientId = `dcr-${randomToken(12)}`;
    notes.client_id = clientId;
    this.sql.exec(
      "INSERT INTO clients (client_id, kind, redirect_uris, metadata, created_at) VALUES (?, 'dcr', ?, ?, ?)",
      clientId,
      JSON.stringify(uris),
      JSON.stringify(body),
      now(),
    );
    return json(
      {
        ...body,
        client_id: clientId,
        client_id_issued_at: Math.floor(now() / 1000),
        redirect_uris: uris,
        token_endpoint_auth_method: "none",
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
      },
      201,
    );
  }

  private async revoke(req: Request, notes: Notes): Promise<Response> {
    const form = await req.formData();
    const token = String(form.get("token") ?? "");
    const hash = await sha256b64url(token);
    const r = this.sql.exec("SELECT family_id FROM refresh_tokens WHERE hash = ?", hash).toArray()[0]
      ?? this.sql.exec("SELECT family_id FROM access_tokens WHERE hash = ?", hash).toArray()[0];
    notes.revoke = { found: !!r, hint: form.get("token_type_hint") };
    if (r) this.revokeFamily(String(r.family_id), "revoked_by_client");
    return new Response(null, { status: 200, headers: { "cache-control": "no-store" } });
  }

  // ------------------------------------------------------- used by mcp.ts

  async grantFromBearer(req: Request, notes: Notes): Promise<GrantContext | null> {
    const auth = req.headers.get("authorization") ?? "";
    const m = /^Bearer (.+)$/i.exec(auth);
    if (!m) {
      notes.bearer = "missing";
      return null;
    }
    const row = this.sql
      .exec(
        "SELECT a.expires_at, a.resource, f.* FROM access_tokens a JOIN families f ON f.id = a.family_id WHERE a.hash = ?",
        await sha256b64url(m[1]!),
      )
      .toArray()[0];
    if (!row) {
      notes.bearer = "unknown";
      return null;
    }
    notes.client_id = row.client_id;
    notes.family_id = row.id;
    if (row.revoked) {
      notes.bearer = "revoked";
      return null;
    }
    if (Number(row.expires_at) <= now()) {
      notes.bearer = "expired";
      return null;
    }
    notes.bearer = "ok";
    return {
      familyId: String(row.id),
      clientId: String(row.client_id),
      profile: String(row.profile),
      resource: row.resource === null ? null : String(row.resource),
      bigList: !!row.big_list,
    };
  }

  get origin(): string {
    return this.env.PUBLIC_ORIGIN;
  }

  /** A follow-up row for something that finished after its response was sent (SSE streams). */
  async recordOutcome(kind: string, data: Record<string, unknown>) {
    this.sql.exec(
      "INSERT INTO recordings (ts, duration_ms, method, path, status, client_id, notes) VALUES (?, 0, 'OUTCOME', ?, 0, ?, ?)",
      now(),
      kind,
      (data.client_id as string | undefined) ?? null,
      JSON.stringify(data),
    );
  }

  setBigList(familyId: string, on: boolean) {
    this.sql.exec("UPDATE families SET big_list = ? WHERE id = ?", on ? 1 : 0, familyId);
  }

  // -------------------------------------------------------------- admin

  private config(): { faults_enabled: boolean; fault_every: number } {
    const rows = this.sql.exec("SELECT key, value FROM config").toArray();
    const m = Object.fromEntries(rows.map((r) => [String(r.key), String(r.value)]));
    return { faults_enabled: m.faults_enabled !== "false", fault_every: Math.max(1, Number(m.fault_every ?? 3)) };
  }

  private async admin(req: Request, url: URL): Promise<Response> {
    if (!this.env.EXPORT_TOKEN || req.headers.get("x-spike-export-token") !== this.env.EXPORT_TOKEN) {
      return json({ error: "forbidden" }, 403);
    }
    const p = url.pathname;
    if (p === "/_spike/config" && req.method === "POST") {
      const body = (await req.json()) as Record<string, unknown>;
      for (const k of ["faults_enabled", "fault_every"]) {
        if (k in body) this.sql.exec("INSERT OR REPLACE INTO config (key, value) VALUES (?, ?)", k, String(body[k]));
      }
      return json(this.config());
    }
    if (p === "/_spike/config") return json(this.config());
    if (p === "/_spike/export") {
      const since = Number(url.searchParams.get("since") ?? 0);
      const limit = Math.min(1000, Number(url.searchParams.get("limit") ?? 500));
      const rows = this.sql.exec("SELECT * FROM recordings WHERE id > ? ORDER BY id LIMIT ?", since, limit).toArray();
      return json({ recordings: rows, next: rows.length ? rows[rows.length - 1]!.id : since });
    }
    if (p === "/_spike/summary") {
      return json({
        clients: this.sql.exec("SELECT client_id, kind, created_at FROM clients").toArray(),
        families: this.sql.exec("SELECT id, client_id, profile, resource, created_at, revoked, revoked_reason FROM families").toArray(),
        per_client: this.sql
          .exec(
            "SELECT client_id, COUNT(*) AS requests, MIN(ts) AS first, MAX(ts) AS last FROM recordings GROUP BY client_id",
          )
          .toArray(),
      });
    }
    return json({ error: "not_found" }, 404);
  }

  // ----------------------------------------------------------- recording

  private async recordable(resp: Response, notes: Notes): Promise<{ status: number; headers: Record<string, string>; body: string }> {
    const headers: Record<string, string> = {};
    resp.headers.forEach((v, k) => (headers[k] = v));
    if (headers.location) headers.location = await this.sealQueryParam(headers.location, "code");
    const ct = headers["content-type"] ?? "";
    let body = "";
    if (ct.includes("text/event-stream")) body = "<sse stream>";
    else if (ct.includes("text/html")) body = "<html omitted>";
    else if (resp.body) {
      const text = await resp.clone().text();
      body = await this.sealJsonFields(text, ["access_token", "refresh_token"]);
    }
    if (notes.sse_events) body = `<sse stream: ${JSON.stringify(notes.sse_events)}>`;
    return { status: resp.status, headers, body: body.slice(0, RECORD_BODY_MAX) };
  }

  private async record(
    req: Request,
    url: URL,
    bodyText: string,
    resp: { status: number; headers: Record<string, string>; body: string },
    notes: Notes,
    started: number,
  ) {
    const headers: Record<string, string> = {};
    for (const [k, v] of req.headers) headers[k] = SECRET_HEADERS.includes(k) ? await this.sealer.seal(v) : v;
    let body = bodyText;
    if ((req.headers.get("content-type") ?? "").includes("application/x-www-form-urlencoded")) {
      const params = new URLSearchParams(bodyText);
      const out: Record<string, string[]> = {};
      for (const [k, v] of params) (out[k] ??= []).push(SECRET_FORM_FIELDS.includes(k) ? await this.sealer.seal(v) : v);
      body = JSON.stringify(out);
    }
    this.sql.exec(
      `INSERT INTO recordings (ts, duration_ms, method, path, query, req_headers, req_body, status, resp_headers, resp_body, client_id, family_id, notes)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      started,
      now() - started,
      req.method,
      url.pathname,
      url.search,
      JSON.stringify(headers),
      body.slice(0, RECORD_BODY_MAX),
      resp.status,
      JSON.stringify(resp.headers),
      resp.body,
      (notes.client_id as string | undefined) ?? null,
      (notes.family_id as string | undefined) ?? null,
      JSON.stringify(notes),
    );
  }

  private async sealJsonFields(text: string, fields: string[]): Promise<string> {
    try {
      const v = JSON.parse(text) as Record<string, unknown>;
      if (v && typeof v === "object") {
        for (const f of fields) if (typeof v[f] === "string") v[f] = await this.sealer.seal(v[f] as string);
        return JSON.stringify(v);
      }
    } catch {
      /* not JSON */
    }
    return text;
  }

  private async sealQueryParam(u: string, name: string): Promise<string> {
    try {
      const url = new URL(u);
      const v = url.searchParams.get(name);
      if (v) url.searchParams.set(name, await this.sealer.seal(v));
      return url.toString();
    } catch {
      return u;
    }
  }
}

// ------------------------------------------------------------- helpers

function redirectError(redirectUri: string, state: string | undefined, error: string, iss: string): Response {
  const to = new URL(redirectUri);
  to.searchParams.set("error", error);
  if (state !== undefined) to.searchParams.set("state", state);
  to.searchParams.set("iss", iss);
  return new Response(null, { status: 302, headers: { location: to.toString(), "cache-control": "no-store" } });
}

function isHttpsOrLoopback(u: string): boolean {
  try {
    const url = new URL(u);
    if (url.protocol === "https:") return true;
    return url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  } catch {
    return false;
  }
}

function sameExceptLoopbackPort(registered: string, presented: string): boolean {
  try {
    const a = new URL(registered);
    const b = new URL(presented);
    const loop = ["127.0.0.1", "[::1]"];
    return (
      a.protocol === "http:" && b.protocol === "http:" && loop.includes(a.hostname) && a.hostname === b.hostname &&
      a.pathname === b.pathname && a.search === b.search
    );
  } catch {
    return false;
  }
}

async function readCapped(res: Response, max: number): Promise<string> {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > max) {
      await reader.cancel();
      return "x".repeat(max + 1);
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return new TextDecoder().decode(out);
}
