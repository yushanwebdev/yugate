//! The admin JSON API for upstream connections and the upstream OAuth callback
//! (endpoints E13, E15; controls C20, C39, C41, C42).
//!
//! A pure function of a request and an [`AdminEnv`]. The Worker adapter
//! supplies storage, outbound fetches and credentials; tests supply fakes.
//! Every route here is behind Cloudflare Access: the adapter's
//! [`AdminEnv::verify_access`] checks the assertion with the admin
//! application's audience before anything else runs.

use serde_json::{Value, json};

pub use crate::admin_manage::{ClientsView, DcrView, GrantView, ProfileVersion, Snapshot};
use subtle::ConstantTimeEq;

use crate::{
    as_server::{Request, Response},
    clock::Clock,
    connection::{Auth, Connection, Status},
    mcp::UpstreamError,
    naming::{self, Alias},
    policy::Trust,
    redirect::canonicalize_resource,
    rng::Rng,
    routes::Method,
    store::{CasOutcome, CasStore},
    tooldef,
    upstream_mcp::Listing,
    upstream_oauth::{
        self, AuthMethod, CallbackError, ClientReg, FormRequest, PendingFlow, Start, TokenSet,
    },
    upstream_pin::{self, Pin, PinError},
    url_policy,
};

/// The admin identity behind a verified Access assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub email: String,
    /// A fingerprint of the Access session (C42); stable while the assertion is.
    pub session: String,
}

/// A short fingerprint of an Access assertion, used as the session identity (C42).
#[must_use]
pub fn session_fingerprint(jwt: &str) -> String {
    use sha2::{Digest, Sha256};
    crate::b64::encode(&Sha256::digest(jwt.as_bytes())[..12])
}

#[derive(Debug, Clone)]
pub struct AdminConfig {
    /// `https://<admin host>`
    pub admin_origin: String,
    /// Gateway and admin hostnames and zone, never valid upstreams.
    pub blocked_hosts: Vec<String>,
}

/// A stored tool snapshot's identity, for the sync diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRef {
    pub hash: String,
    pub name: String,
    pub approved: bool,
}

#[allow(async_fn_in_trait)]
pub trait AdminEnv {
    type Kv: CasStore;
    type R: Rng;
    type Clk: Clock;

    fn config(&self) -> &AdminConfig;
    fn kv(&self) -> &Self::Kv;
    fn rng(&self) -> &Self::R;
    fn clock(&self) -> &Self::Clk;

    /// Verify the Access assertion against the admin application's audience and the owner.
    async fn verify_access(&self, jwt: &str) -> Option<Identity>;

    async fn list_connections(&self) -> Result<Vec<Connection>, ()>;
    async fn get_connection(&self, id: &str) -> Result<Option<Connection>, ()>;
    async fn put_connection(&self, c: &Connection) -> Result<(), ()>;
    /// Write `c` only if the stored row is still in status `from`. `Ok(false)`:
    /// the connection was deleted or changed meanwhile, so nothing was written.
    /// Every read-modify-write on an existing connection goes through this, so a
    /// slow callback cannot resurrect a deleted connection or undo a suspend.
    async fn transition_connection(&self, c: &Connection, from: Status) -> Result<bool, ()>;
    /// Remove the connection, its bindings, snapshots and credentials.
    async fn delete_connection(&self, id: &str) -> Result<(), ()>;

    /// GET a JSON document through the outbound wrapper (policy, byte cap, deadline).
    async fn fetch_json(&self, url: &str) -> Result<Value, ()>;
    /// POST a form to a pinned token endpoint; returns status and body.
    async fn post_form(&self, req: &FormRequest) -> Result<(u16, Vec<u8>), ()>;
    /// POST JSON to a pinned registration endpoint.
    async fn post_json(&self, url: &str, body: &Value) -> Result<(u16, Value), ()>;

    /// The registered client with its secret, from the connection's Durable Object.
    async fn client_reg(&self, c: &Connection) -> Result<Option<ClientReg>, ()>;
    async fn save_client(&self, id: &str, reg: &ClientReg) -> Result<(), ()>;
    /// Re-seal the connection's stored credentials under the active key. `Ok(true)`:
    /// something is still under another key. `Err`: a record could not be opened.
    async fn reseal(&self, _c: &Connection) -> Result<bool, ()> {
        Ok(false)
    }
    async fn save_tokens(&self, id: &str, t: &TokenSet) -> Result<(), ()>;

    async fn list_upstream(&self, c: &Connection) -> Result<Listing, UpstreamError>;
    async fn known_snapshots(&self, id: &str) -> Result<Vec<SnapshotRef>, ()>;
    async fn add_snapshots(&self, id: &str, new: &[(String, Value)]) -> Result<(), ()>;

    // Tool approval, profiles, clients, grants and the audit view (M5). The
    // defaults refuse, so an environment implements only what it serves.
    async fn snapshots(&self, _id: &str) -> Result<Vec<Snapshot>, ()> {
        Err(())
    }
    async fn set_snapshot_approved(
        &self,
        _id: &str,
        _hash: &str,
        _approved: bool,
    ) -> Result<bool, ()> {
        Err(())
    }
    async fn profiles(&self) -> Result<Vec<ProfileVersion>, ()> {
        Err(())
    }
    /// Insert the version, its bindings and tools in one transaction; `false` when it exists.
    async fn create_profile(&self, _p: &ProfileVersion) -> Result<bool, ()> {
        Err(())
    }
    async fn set_profile_active(
        &self,
        _name: &str,
        _version: u32,
        _active: bool,
    ) -> Result<bool, ()> {
        Err(())
    }
    async fn clients(&self) -> Result<ClientsView, ()> {
        Err(())
    }
    async fn set_host_allowed(&self, _host: &str, _allowed: bool) -> Result<(), ()> {
        Err(())
    }
    async fn set_dcr_approved(&self, _client_id: &str, _approved: bool) -> Result<bool, ()> {
        Err(())
    }
    async fn grants(&self) -> Result<Vec<GrantView>, ()> {
        Err(())
    }
    async fn revoke_grant(&self, _id: &str) -> Result<bool, ()> {
        Err(())
    }
    async fn audit(&self, _before: Option<u64>, _limit: u32) -> Result<Vec<Value>, ()> {
        Err(())
    }
}

pub(crate) fn j(status: u16, v: &Value) -> Response {
    Response::json(status, v).no_store()
}

pub(crate) fn err(status: u16, code: &str) -> Response {
    j(status, &json!({"error": code}))
}

const FLOW_KEY: &str = "upstream_flow";
const MAX_TOOLS_PER_SYNC: usize = 500;
const MAX_SNAPSHOTS_PER_CONNECTION: usize = 1000;

fn view(c: &Connection) -> Value {
    json!({
        "id": c.id, "alias": c.alias, "url": c.url, "trust": c.trust, "ttl_ms": c.ttl_ms,
        "status": c.status, "auth": c.auth, "scopes": c.scopes, "pin": c.pin,
        "client_id": c.client_id, "needs_reauth": c.needs_reauth, "private_source": c.private_source,
        "typed_confirmation_required": c.typed_confirmation,
    })
}

pub(crate) fn json_body(req: &Request<'_>) -> Result<Value, Response> {
    let ct_ok = req
        .header("content-type")
        .and_then(|c| c.split(';').next())
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"));
    if !ct_ok {
        return Err(err(415, "json_required"));
    }
    crate::jsonrpc::parse_strict(req.body).map_err(|_| err(400, "bad_json"))
}

/// Gate for the admin app's static files: the same Access check as the API
/// (C20), so the shell is not served to anyone the API would refuse. `Ok` means
/// the caller is the owner.
pub async fn app_gate<E: AdminEnv>(env: &E, req: &Request<'_>) -> Result<(), Response> {
    let Some(jwt) = req.header("cf-access-jwt-assertion") else {
        return Err(Response::empty(403));
    };
    match env.verify_access(jwt).await {
        Some(_) => Ok(()),
        None => Err(Response::empty(403)),
    }
}

/// Which static file an admin-host path maps to: the built shell for the app's
/// own screens, a hashed asset under `/admin/assets/`, nothing otherwise.
#[derive(Debug, PartialEq, Eq)]
pub enum AppFile<'a> {
    Shell,
    Asset(&'a str),
}

#[must_use]
pub fn app_file(path: &str) -> Option<AppFile<'_>> {
    if let Some(name) = path.strip_prefix("/admin/assets/") {
        let ok = !name.is_empty()
            && name.len() <= 128
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            && !name.starts_with('.')
            && !name.contains("..");
        return ok.then_some(AppFile::Asset(name));
    }
    match path.trim_end_matches('/') {
        "/admin" | "/admin/connections" | "/admin/profiles" | "/admin/clients"
        | "/admin/grants" | "/admin/audit" => Some(AppFile::Shell),
        _ => None,
    }
}

/// Serve an admin-host API or callback request. `None` means "not mine".
pub async fn handle<E: AdminEnv>(env: &E, req: &Request<'_>) -> Option<Response> {
    let path = req.path;
    let callback = path.strip_prefix("/oauth/upstream/callback/");
    if callback.is_none() && !path.starts_with("/api/admin/") {
        return None;
    }
    // Identity first: nothing below runs for an unauthenticated caller (C20).
    let Some(jwt) = req.header("cf-access-jwt-assertion") else {
        return Some(Response::empty(403));
    };
    let Some(who) = env.verify_access(jwt).await else {
        return Some(Response::empty(403));
    };

    if let Some(id) = callback {
        return Some(if req.method == Method::Get {
            callback_get(env, req, id, &who).await
        } else {
            err(405, "method_not_allowed")
        });
    }

    // C41: JSON only, a custom header, the admin origin, no CORS.
    if req.method != Method::Get {
        if req.header("x-yugate-admin") != Some("1") {
            return Some(err(403, "missing_admin_header"));
        }
        if req.header("origin") != Some(env.config().admin_origin.as_str()) {
            return Some(err(403, "bad_origin"));
        }
    }
    let rest = path.strip_prefix("/api/admin/").unwrap_or_default();
    let parts: Vec<&str> = rest.split('/').collect();
    if let Some(r) = crate::admin_manage::route(env, req, &parts, &who).await {
        return Some(r);
    }
    Some(match (req.method, parts.as_slice()) {
        (Method::Get, ["connections"]) => list(env).await,
        (Method::Post, ["connections"]) => create(env, req).await,
        (Method::Delete, ["connections", id]) => delete(env, id).await,
        (Method::Post, ["connections", id, action]) => action_on(env, req, id, action, &who).await,
        _ => err(404, "not_found"),
    })
}

async fn list<E: AdminEnv>(env: &E) -> Response {
    match env.list_connections().await {
        Ok(cs) => j(
            200,
            &json!({"connections": cs.iter().map(view).collect::<Vec<_>>()}),
        ),
        Err(()) => err(503, "unavailable"),
    }
}

fn blocked(env: &impl AdminEnv) -> Vec<&str> {
    env.config()
        .blocked_hosts
        .iter()
        .map(String::as_str)
        .collect()
}

fn discovery_urls(resource: &str, well_known: &str) -> Vec<String> {
    let Ok(u) = url::Url::parse(resource) else {
        return vec![];
    };
    let origin = format!("{}://{}", u.scheme(), u.host_str().unwrap_or_default());
    let path = u.path().trim_end_matches('/');
    let mut out = vec![format!("{origin}/.well-known/{well_known}{path}")];
    if !path.is_empty() {
        out.push(format!("{origin}/.well-known/{well_known}"));
    }
    out
}

fn as_discovery_urls(issuer: &str) -> Vec<String> {
    let Ok(u) = url::Url::parse(issuer) else {
        return vec![];
    };
    let origin = format!("{}://{}", u.scheme(), u.host_str().unwrap_or_default());
    let path = u.path().trim_end_matches('/');
    let mut out = vec![
        format!("{origin}/.well-known/oauth-authorization-server{path}"),
        format!("{origin}/.well-known/openid-configuration{path}"),
    ];
    if !path.is_empty() {
        out.push(format!("{origin}{path}/.well-known/openid-configuration"));
    }
    out
}

async fn first_doc<E: AdminEnv>(env: &E, urls: &[String]) -> Option<Value> {
    for u in urls {
        if let Ok(v) = env.fetch_json(u).await {
            return Some(v);
        }
    }
    None
}

fn pin_error(e: PinError) -> &'static str {
    match e {
        PinError::BadResource => "bad_resource",
        PinError::ResourceMismatch => "resource_mismatch",
        PinError::NoAuthorizationServer => "no_authorization_server",
        PinError::IssuerMismatch => "issuer_mismatch",
        PinError::BadEndpoint => "bad_endpoint",
        PinError::EndpointHost => "endpoint_host",
        PinError::NoPkceS256 => "no_pkce_s256",
        PinError::ScopeNotOffered => "scope_not_offered",
        PinError::Malformed => "malformed_metadata",
    }
}

/// The result of one pin check run.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PinCheck {
    pub checked: usize,
    /// Aliases suspended because the upstream's endpoints changed (C39).
    pub suspended: Vec<String>,
    /// Aliases that looked drifted for the first time; suspended only if the
    /// next run (at least [`DRIFT_CONFIRM_MS`] later) sees the same.
    pub pending: Vec<String>,
    /// Aliases whose metadata could not be fetched or was not usable; left as
    /// they are, since a network blip or a maintenance page must not turn a
    /// working connection off.
    pub unreachable: Vec<String>,
}

/// The result of one key-rotation sweep.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Resealed {
    pub checked: usize,
    /// Aliases whose records were all under the active key by the end.
    pub migrated: usize,
    /// Aliases still holding a record under a retired key (try again next run).
    pub pending: Vec<String>,
    /// Aliases with a record that cannot be opened (the key is gone or the data is bad).
    pub unreadable: Vec<String>,
}

/// Move every connection's sealed credentials to the active key (C30). The daily
/// cron runs this, so "has every connection moved?" has an answer: when `pending`
/// and `unreadable` are both empty, the old key can be dropped.
pub async fn reseal_all<E: AdminEnv>(env: &E) -> Result<Resealed, ()> {
    let mut out = Resealed::default();
    for c in env.list_connections().await? {
        if c.auth == Auth::None {
            continue;
        }
        out.checked += 1;
        match env.reseal(&c).await {
            Ok(false) => out.migrated += 1,
            Ok(true) => out.pending.push(c.alias.clone()),
            Err(()) => out.unreadable.push(c.alias.clone()),
        }
    }
    Ok(out)
}

/// A drift must be seen on two runs this far apart before it suspends anything.
pub const DRIFT_CONFIRM_MS: u64 = 12 * 3_600_000;

fn drift_key(id: &str) -> String {
    format!("drift:{id}")
}

/// A usable authorization server document names its issuer and both endpoints.
/// Anything else (an error body that happens to be JSON, a different document at
/// a fallback URL) says nothing about drift.
fn usable_asm(asm: &Value) -> bool {
    ["issuer", "token_endpoint", "authorization_endpoint"]
        .iter()
        .all(|k| asm[*k].as_str().is_some_and(|v| !v.is_empty()))
}

/// Re-fetch each served connection's authorization server metadata and suspend
/// any whose issuer or endpoints no longer match the pin (C39). To keep a
/// transient bad answer from switching off a healthy connection, the drift must
/// show on two runs at least [`DRIFT_CONFIRM_MS`] apart. A suspended connection
/// is marked `needs_reauth`, so it cannot be resumed; the owner deletes and
/// re-adds it, which pins the new endpoints afresh (DD8: no re-pin action yet).
pub async fn check_pins<E: AdminEnv>(env: &E) -> Result<PinCheck, ()> {
    let mut out = PinCheck::default();
    for c in env.list_connections().await? {
        let Some(pin) = c.pin.clone() else { continue };
        if !matches!(c.status, Status::Active | Status::Unauthorized) {
            continue;
        }
        out.checked += 1;
        let asm = first_doc(env, &as_discovery_urls(&pin.issuer))
            .await
            .filter(usable_asm);
        let Some(asm) = asm else {
            out.unreachable.push(c.alias.clone());
            continue;
        };
        let key = drift_key(&c.id);
        let seen = env.kv().get(&key).await.map_err(|_| ())?;
        let first_seen = seen
            .as_ref()
            .and_then(|r| serde_json::from_slice::<u64>(&r.value).ok())
            .filter(|t| *t != 0);
        let write = |value: u64, version: Option<u64>| {
            let v = serde_json::to_vec(&value).expect("serializes");
            async move { env.kv().compare_and_swap(&key, version, v).await }
        };
        if !upstream_pin::drifted(&pin, &asm) {
            if first_seen.is_some() {
                write(0, seen.as_ref().map(|r| r.version))
                    .await
                    .map_err(|_| ())?;
            }
            continue;
        }
        let now = env.clock().now().0;
        let Some(first) = first_seen else {
            write(now, seen.as_ref().map(|r| r.version))
                .await
                .map_err(|_| ())?;
            out.pending.push(c.alias.clone());
            continue;
        };
        if now.saturating_sub(first) < DRIFT_CONFIRM_MS {
            out.pending.push(c.alias.clone());
            continue;
        }
        // Write onto a fresh copy so an edit made while we were fetching (a relabel,
        // a new TTL) is not undone; only status and needs_reauth change.
        let Some(mut fresh) = env.get_connection(&c.id).await? else {
            continue;
        };
        if !matches!(fresh.status, Status::Active | Status::Unauthorized)
            || fresh.pin.as_ref() != Some(&pin)
        {
            continue;
        }
        let from = fresh.status;
        fresh.status = Status::Suspended;
        fresh.needs_reauth = true;
        // Ok(false): the owner changed it meanwhile, which is as good.
        if env.transition_connection(&fresh, from).await? {
            out.suspended.push(fresh.alias);
        }
    }
    Ok(out)
}

async fn create<E: AdminEnv>(env: &E, req: &Request<'_>) -> Response {
    let body = match json_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let alias = body["alias"].as_str().unwrap_or_default();
    let url_in = body["url"].as_str().unwrap_or_default();
    let auth = match body["auth"].as_str() {
        Some("none") => Auth::None,
        Some("static") => Auth::Static,
        Some("dcr") => Auth::Dcr,
        Some("cimd") => return err(400, "cimd_not_supported_yet"),
        _ => return err(400, "bad_auth"),
    };
    let trust = match body["trust"].as_str() {
        Some("trusted") => Trust::Trusted,
        _ => Trust::Untrusted,
    };
    let scopes: Vec<String> = body["scopes"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if scopes
        .iter()
        .any(|s| s.is_empty() || s.contains([' ', '"', '\\']) || s.len() > 200)
        || scopes.len() > 20
    {
        return err(400, "bad_scopes");
    }
    let blk = blocked(env);
    let Ok(parsed) = url_policy::check_outbound(url_in, &blk) else {
        return err(400, "bad_url");
    };
    let Some(resource) = canonicalize_resource(parsed.as_str()) else {
        return err(400, "bad_url");
    };
    let Ok(existing) = env.list_connections().await else {
        return err(503, "unavailable");
    };
    if existing.iter().any(|c| c.alias == alias) {
        return err(409, "alias_taken");
    }
    let Ok(mut conn) = Connection::new(
        env.rng(),
        alias,
        &resource,
        trust,
        body["ttl_ms"].as_u64().unwrap_or(60_000),
        auth,
        scopes.clone(),
    ) else {
        return err(400, "bad_alias");
    };

    let mut typed = None;
    if auth != Auth::None {
        let Some(prm) =
            first_doc(env, &discovery_urls(&resource, "oauth-protected-resource")).await
        else {
            return err(502, "no_resource_metadata");
        };
        let issuer = body["issuer"]
            .as_str()
            .map(str::to_owned)
            .or_else(|| prm["authorization_servers"][0].as_str().map(str::to_owned))
            .unwrap_or_default();
        let Some(asm) = first_doc(env, &as_discovery_urls(&issuer)).await else {
            return err(502, "no_authorization_server_metadata");
        };
        let proposal = match upstream_pin::propose(&resource, &prm, &issuer, &asm, &scopes, &blk) {
            Ok(p) => p,
            Err(e) => return err(422, pin_error(e)),
        };
        typed = proposal.typed_confirmation;
        conn.typed_confirmation = typed.clone();
        conn.pin = Some(proposal.pin);
    }
    if auth == Auth::Static {
        let c = &body["client"];
        let Some(client_id) = c["client_id"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 512)
        else {
            return err(400, "client_id_required");
        };
        let secret = c["client_secret"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let methods = conn
            .pin
            .as_ref()
            .map(|p| p.auth_methods.clone())
            .unwrap_or_default();
        let method = match (&secret, c["auth_method"].as_str()) {
            (None, _) => AuthMethod::None,
            (Some(_), Some("client_secret_post")) => AuthMethod::Post,
            (Some(_), Some("client_secret_basic")) => AuthMethod::Basic,
            (Some(_), _)
                if methods.iter().any(|m| m == "client_secret_basic") || methods.is_empty() =>
            {
                AuthMethod::Basic
            }
            (Some(_), _) => AuthMethod::Post,
        };
        let reg = ClientReg {
            client_id: client_id.to_owned(),
            secret,
            method,
        };
        if env.save_client(&conn.id, &reg).await.is_err() {
            return err(503, "unavailable");
        }
        conn.client_id = Some(reg.client_id);
        conn.client_method = Some(method);
    }
    if env.put_connection(&conn).await.is_err() {
        return err(503, "unavailable");
    }
    j(
        201,
        &json!({"connection": view(&conn), "typed_confirmation": typed}),
    )
}

async fn delete<E: AdminEnv>(env: &E, id: &str) -> Response {
    if !Connection::valid_id(id) {
        return err(404, "not_found");
    }
    match env.delete_connection(id).await {
        Ok(()) => j(200, &json!({"deleted": id})),
        Err(()) => err(503, "unavailable"),
    }
}

async fn action_on<E: AdminEnv>(
    env: &E,
    req: &Request<'_>,
    id: &str,
    action: &str,
    who: &Identity,
) -> Response {
    if !Connection::valid_id(id) {
        return err(404, "not_found");
    }
    let mut conn = match env.get_connection(id).await {
        Ok(Some(c)) => c,
        Ok(None) => return err(404, "not_found"),
        Err(()) => return err(503, "unavailable"),
    };
    match action {
        "confirm" => confirm(env, req, &mut conn).await,
        "authorize" => authorize(env, &mut conn, who).await,
        "sync" => sync(env, &conn).await,
        "suspend" | "resume" => {
            let from = conn.status;
            conn.status = match (action, conn.status) {
                ("suspend", Status::Active) => Status::Suspended,
                ("resume", Status::Suspended) if conn.pin.is_none() || !conn.needs_reauth => {
                    if conn.auth == Auth::None || conn.client_id.is_some() {
                        Status::Active
                    } else {
                        Status::Unauthorized
                    }
                }
                _ => return err(409, "bad_state"),
            };
            put_from(env, &conn, from).await
        }
        _ => err(404, "not_found"),
    }
}

async fn put_from<E: AdminEnv>(env: &E, c: &Connection, from: Status) -> Response {
    match env.transition_connection(c, from).await {
        Ok(true) => j(200, &json!({"connection": view(c)})),
        Ok(false) => err(409, "changed"),
        Err(()) => err(503, "unavailable"),
    }
}

async fn confirm<E: AdminEnv>(env: &E, req: &Request<'_>, conn: &mut Connection) -> Response {
    let body = match json_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    if conn.status != Status::Pending {
        return err(409, "bad_state");
    }
    if conn.typed_confirmation.is_some() {
        let want = conn
            .pin
            .as_ref()
            .and_then(|p| url::Url::parse(&p.issuer).ok())
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_default();
        let got = body["typed"].as_str().unwrap_or_default();
        if want.is_empty()
            || !bool::from(
                got.trim()
                    .to_ascii_lowercase()
                    .as_bytes()
                    .ct_eq(want.as_bytes()),
            )
        {
            return err(403, "typed_confirmation_mismatch");
        }
    }
    let from = conn.status;
    conn.typed_confirmation = None;
    conn.status = if conn.auth == Auth::None {
        Status::Active
    } else {
        Status::Unauthorized
    };
    put_from(env, conn, from).await
}

fn callback_uri(env: &impl AdminEnv, id: &str) -> String {
    format!("{}/oauth/upstream/callback/{id}", env.config().admin_origin)
}

async fn authorize<E: AdminEnv>(env: &E, conn: &mut Connection, who: &Identity) -> Response {
    let Some(pin) = conn.pin.clone() else {
        return err(409, "no_pin");
    };
    if !matches!(conn.status, Status::Unauthorized | Status::Active) {
        return err(409, "bad_state");
    }
    let redirect_uri = callback_uri(env, &conn.id);
    // The client: static (already saved), or register one now (DCR).
    let reg = match conn.auth {
        Auth::Static => match env.client_reg(conn).await {
            Ok(Some(r)) => r,
            Ok(None) => return err(409, "no_client"),
            Err(()) => return err(503, "unavailable"),
        },
        Auth::Dcr => match env.client_reg(conn).await {
            // After `invalid_client` the stored registration is the thing the upstream
            // rejected, so authorize with a fresh one.
            Ok(Some(r)) if !conn.client_rejected => r,
            Ok(_) => match register(env, conn, &pin, &redirect_uri).await {
                Ok(r) => r,
                Err(resp) => return resp,
            },
            Err(()) => return err(503, "unavailable"),
        },
        _ => return err(409, "bad_state"),
    };
    let (url, flow) = match upstream_oauth::begin(
        &pin,
        &reg,
        Start {
            connection_id: &conn.id,
            redirect_uri: &redirect_uri,
            identity: &who.email,
            session: &who.session,
        },
        env.rng(),
        env.clock(),
    ) {
        Ok(x) => x,
        Err(_) => return err(500, "internal"),
    };
    // One flow at a time (C42): take the slot, unless a live one holds it.
    let kv = env.kv();
    let Ok(row) = kv.get(FLOW_KEY).await else {
        return err(503, "unavailable");
    };
    let (expected, live) = match &row {
        Some(r) => {
            let cur = serde_json::from_slice::<Option<PendingFlow>>(&r.value)
                .ok()
                .flatten();
            let live = cur.is_some_and(|f| {
                !env.clock()
                    .now()
                    .reached(f.started_at.plus_secs(upstream_oauth::FLOW_TTL_SECS))
            });
            (Some(r.version), live)
        }
        None => (None, false),
    };
    if live {
        return err(409, "flow_in_progress");
    }
    let value = serde_json::to_vec(&Some(&flow)).unwrap_or_default();
    match kv.compare_and_swap(FLOW_KEY, expected, value).await {
        Ok(CasOutcome::Written(_)) => j(200, &json!({"authorization_url": url})),
        Ok(CasOutcome::Conflict) => err(409, "flow_in_progress"),
        Err(_) => err(503, "unavailable"),
    }
}

async fn register<E: AdminEnv>(
    env: &E,
    conn: &mut Connection,
    pin: &Pin,
    redirect_uri: &str,
) -> Result<ClientReg, Response> {
    let Some(endpoint) = &pin.registration_endpoint else {
        return Err(err(409, "no_registration_endpoint"));
    };
    let mut body = json!({
        "client_name": "yugate",
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": if pin.auth_methods.iter().any(|m| m == "none") { "none" } else { "client_secret_post" },
    });
    if !pin.scopes.is_empty() {
        body["scope"] = json!(pin.scopes.join(" "));
    }
    let Ok((status, doc)) = env.post_json(endpoint, &body).await else {
        return Err(err(502, "registration_failed"));
    };
    let client_id = doc["client_id"].as_str().filter(|s| !s.is_empty());
    let (true, Some(client_id)) = ((200..300).contains(&status), client_id) else {
        return Err(err(502, "registration_failed"));
    };
    let secret = doc["client_secret"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let method = match (&secret, doc["token_endpoint_auth_method"].as_str()) {
        (None, _) => AuthMethod::None,
        (Some(_), Some("client_secret_basic")) => AuthMethod::Basic,
        (Some(_), _) => AuthMethod::Post,
    };
    let reg = ClientReg {
        client_id: client_id.to_owned(),
        secret,
        method,
    };
    if env.save_client(&conn.id, &reg).await.is_err() {
        return Err(err(503, "unavailable"));
    }
    conn.client_id = Some(reg.client_id.clone());
    conn.client_method = Some(method);
    if env.put_connection(conn).await.is_err() {
        return Err(err(503, "unavailable"));
    }
    Ok(reg)
}

fn redirect(env: &impl AdminEnv, query: &str) -> Response {
    Response::new(302, vec![])
        .with(
            "Location",
            &format!("{}/admin/connections?{query}", env.config().admin_origin),
        )
        .with("Cache-Control", "no-store")
        .with("Referrer-Policy", "no-referrer")
}

async fn callback_get<E: AdminEnv>(
    env: &E,
    req: &Request<'_>,
    id: &str,
    who: &Identity,
) -> Response {
    let fail = |code: &str| redirect(env, &format!("error={code}"));
    if !Connection::valid_id(id) {
        return err(404, "not_found");
    }
    let params: Vec<(String, String)> = url::form_urlencoded::parse(req.query.as_bytes())
        .into_owned()
        .collect();
    let kv = env.kv();
    let Ok(Some(row)) = kv.get(FLOW_KEY).await else {
        return fail("no_flow");
    };
    let Some(flow) = serde_json::from_slice::<Option<PendingFlow>>(&row.value)
        .ok()
        .flatten()
    else {
        return fail("no_flow");
    };
    if flow.connection_id != id {
        return fail("no_flow");
    }
    let Ok(Some(mut conn)) = env.get_connection(id).await else {
        return fail("no_connection");
    };
    let Some(pin) = conn.pin.clone() else {
        return fail("no_pin");
    };
    let code = match upstream_oauth::check_callback(
        &pin,
        &flow,
        &params,
        &who.email,
        &who.session,
        env.clock(),
    ) {
        Ok(c) => c,
        // A bad state or another session must not consume the live flow: only the real owner can finish it.
        Err(CallbackError::BadState | CallbackError::WrongSession | CallbackError::BadIssuer) => {
            return fail("invalid_callback");
        }
        Err(e) => {
            consume(env, row.version).await;
            return fail(match e {
                CallbackError::Expired => "flow_expired",
                CallbackError::Denied(_) => "denied",
                _ => "no_code",
            });
        }
    };
    // The flow is single use: take it before spending the code.
    if !consume(env, row.version).await {
        return fail("no_flow");
    }
    let Ok(Some(reg)) = env.client_reg(&conn).await else {
        return fail("no_client");
    };
    let request = upstream_oauth::exchange_request(&pin, &reg, &code, &flow);
    let Ok((status, body)) = env.post_form(&request).await else {
        return fail("exchange_failed");
    };
    if !(200..300).contains(&status) {
        return fail("exchange_failed");
    }
    let Ok(tokens) = upstream_oauth::parse_token_response(&body, env.clock().now(), None) else {
        return fail("exchange_failed");
    };
    // Move the row first, and only if it is still as we read it: a connection
    // deleted or suspended while the exchange ran stays deleted or suspended and
    // no tokens are written for it.
    let from = conn.status;
    conn.status = Status::Active;
    conn.needs_reauth = false;
    conn.client_rejected = false;
    match env.transition_connection(&conn, from).await {
        Ok(true) => {}
        Ok(false) => return fail("changed"),
        Err(()) => return fail("storage"),
    }
    if env.save_tokens(id, &tokens).await.is_err() {
        // Put the old state back (best effort) so nothing claims to be authorized without tokens.
        conn.status = from;
        let _ = env.transition_connection(&conn, Status::Active).await;
        return fail("storage");
    }
    redirect(env, &format!("connected={id}"))
}

async fn consume<E: AdminEnv>(env: &E, version: u64) -> bool {
    matches!(
        env.kv()
            .compare_and_swap(FLOW_KEY, Some(version), b"null".to_vec())
            .await,
        Ok(CasOutcome::Written(_))
    )
}

async fn sync<E: AdminEnv>(env: &E, conn: &Connection) -> Response {
    if conn.status != Status::Active {
        return err(409, "bad_state");
    }
    let listing = match env.list_upstream(conn).await {
        Ok(l) => l,
        Err(UpstreamError::NeedsReauth) => return err(409, "needs_reauth"),
        Err(_) => return err(502, "upstream_failed"),
    };
    let Ok(alias) = Alias::new(&conn.alias) else {
        return err(500, "internal");
    };
    let Ok(known) = env.known_snapshots(&conn.id).await else {
        return err(503, "unavailable");
    };
    let (mut new, mut changed, mut unchanged, mut rejected) = (vec![], vec![], vec![], vec![]);
    let mut to_add: Vec<(String, Value)> = vec![];
    let mut seen = std::collections::HashSet::new();
    let truncated = listing.tools.len() > MAX_TOOLS_PER_SYNC;
    for raw in listing.tools.iter().take(MAX_TOOLS_PER_SYNC) {
        // Upstream text is hostile (T21, T22): bounded, escaped, and with fixed reasons.
        let name = shown_name(raw["name"].as_str().unwrap_or_default());
        let def = match tooldef::validate(raw) {
            Ok(d) => d,
            Err(_) => {
                rejected.push(json!({"name": name, "reason": "invalid definition"}));
                continue;
            }
        };
        if naming::format(&alias, &def.name).is_err() {
            rejected.push(json!({"name": name, "reason": "invalid name"}));
            continue;
        }
        if !seen.insert(def.name.clone()) {
            rejected.push(json!({"name": name, "reason": "duplicate name"}));
            continue;
        }
        if known.iter().any(|k| k.hash == def.hash) {
            unchanged.push(json!({"name": def.name, "hash": def.hash}));
        } else {
            let had = known.iter().any(|k| k.name == def.name);
            let entry = json!({"name": def.name, "hash": def.hash});
            if had {
                changed.push(entry)
            } else {
                new.push(entry)
            }
            to_add.push((def.hash.clone(), def.definition));
        }
    }
    if known.len() + to_add.len() > MAX_SNAPSHOTS_PER_CONNECTION {
        // A hostile upstream that varies its definitions must not grow the table without bound.
        return err(409, "too_many_snapshots");
    }
    if !to_add.is_empty() && env.add_snapshots(&conn.id, &to_add).await.is_err() {
        return err(503, "unavailable");
    }
    j(
        200,
        &json!({"new": new, "changed": changed, "unchanged": unchanged, "rejected": rejected,
                "truncated": truncated, "ttl_ms": listing.ttl_ms}),
    )
}

/// An upstream-supplied name as the admin API may repeat it: escaped and short.
fn shown_name(raw: &str) -> String {
    let mut out = String::new();
    for c in raw.chars().flat_map(char::escape_default) {
        if out.len() + c.len_utf8() > 64 {
            out.push('…');
            break;
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::HashMap;

    use super::*;
    use crate::{
        clock::ManualClock,
        rng::TestRng,
        store::{MemStore, block_on_ready},
        upstream_mcp::Era,
    };

    const ADMIN: &str = "https://gw-admin.example.org";

    #[derive(Default)]
    struct State {
        conns: HashMap<String, Connection>,
        docs: HashMap<String, Value>,
        token_status: u16,
        clients: HashMap<String, ClientReg>,
        tokens: Vec<String>,
        tools: Vec<Value>,
        snaps: Vec<(String, String)>,
        registrations: u32,
        registration_scope: Option<Value>,
        forms: Vec<FormRequest>,
        /// Simulate the owner deleting or suspending the connection while the code exchange runs.
        during_exchange: Option<Status>,
    }

    struct Fake {
        cfg: AdminConfig,
        kv: MemStore,
        rng: TestRng,
        clock: ManualClock,
        st: RefCell<State>,
    }

    impl AdminEnv for Fake {
        type Kv = MemStore;
        type R = TestRng;
        type Clk = ManualClock;
        fn config(&self) -> &AdminConfig {
            &self.cfg
        }
        fn kv(&self) -> &MemStore {
            &self.kv
        }
        fn rng(&self) -> &TestRng {
            &self.rng
        }
        fn clock(&self) -> &ManualClock {
            &self.clock
        }
        async fn verify_access(&self, jwt: &str) -> Option<Identity> {
            let session = jwt.strip_prefix("owner-")?;
            Some(Identity {
                email: "me@example.org".into(),
                session: session.into(),
            })
        }
        async fn list_connections(&self) -> Result<Vec<Connection>, ()> {
            Ok(self.st.borrow().conns.values().cloned().collect())
        }
        async fn get_connection(&self, id: &str) -> Result<Option<Connection>, ()> {
            Ok(self.st.borrow().conns.get(id).cloned())
        }
        async fn put_connection(&self, c: &Connection) -> Result<(), ()> {
            self.st.borrow_mut().conns.insert(c.id.clone(), c.clone());
            Ok(())
        }
        async fn transition_connection(&self, c: &Connection, from: Status) -> Result<bool, ()> {
            let mut st = self.st.borrow_mut();
            match st.conns.get(&c.id) {
                Some(cur) if cur.status == from => {
                    st.conns.insert(c.id.clone(), c.clone());
                    Ok(true)
                }
                _ => Ok(false),
            }
        }
        async fn delete_connection(&self, id: &str) -> Result<(), ()> {
            self.st.borrow_mut().conns.remove(id);
            Ok(())
        }
        async fn fetch_json(&self, url: &str) -> Result<Value, ()> {
            self.st.borrow().docs.get(url).cloned().ok_or(())
        }
        async fn post_form(&self, req: &FormRequest) -> Result<(u16, Vec<u8>), ()> {
            let mut st = self.st.borrow_mut();
            st.forms.push(req.clone());
            match st.during_exchange {
                Some(Status::Pending) => st.conns.clear(),
                Some(s) => st.conns.values_mut().for_each(|c| c.status = s),
                None => {}
            }
            let body = json!({"access_token":"at-1","refresh_token":"rt-1","expires_in":3600,"token_type":"Bearer"});
            Ok((st.token_status, body.to_string().into_bytes()))
        }
        async fn post_json(&self, _url: &str, body: &Value) -> Result<(u16, Value), ()> {
            let mut st = self.st.borrow_mut();
            st.registrations += 1;
            st.registration_scope = body.get("scope").cloned();
            Ok((201, json!({"client_id":"dcr-client"})))
        }
        async fn client_reg(&self, c: &Connection) -> Result<Option<ClientReg>, ()> {
            Ok(self.st.borrow().clients.get(&c.id).cloned())
        }
        async fn save_client(&self, id: &str, reg: &ClientReg) -> Result<(), ()> {
            self.st.borrow_mut().clients.insert(id.into(), reg.clone());
            Ok(())
        }
        async fn save_tokens(&self, _id: &str, t: &TokenSet) -> Result<(), ()> {
            self.st.borrow_mut().tokens.push(t.access_token.clone());
            Ok(())
        }
        async fn list_upstream(&self, _c: &Connection) -> Result<Listing, UpstreamError> {
            Ok(Listing {
                tools: self.st.borrow().tools.clone(),
                ttl_ms: Some(60_000),
                era: Era::Modern,
            })
        }
        async fn known_snapshots(&self, _id: &str) -> Result<Vec<SnapshotRef>, ()> {
            Ok(self
                .st
                .borrow()
                .snaps
                .iter()
                .map(|(h, n)| SnapshotRef {
                    hash: h.clone(),
                    name: n.clone(),
                    approved: false,
                })
                .collect())
        }
        async fn add_snapshots(&self, _id: &str, new: &[(String, Value)]) -> Result<(), ()> {
            for (h, d) in new {
                self.st
                    .borrow_mut()
                    .snaps
                    .push((h.clone(), d["name"].as_str().unwrap().to_owned()));
            }
            Ok(())
        }
    }

    fn fake(host: &str, issuer: &str) -> Fake {
        let mut docs = HashMap::new();
        docs.insert(
            format!("https://{host}/.well-known/oauth-protected-resource/mcp"),
            json!({"resource":format!("https://{host}/mcp"),"authorization_servers":[issuer]}),
        );
        let ih = issuer.trim_start_matches("https://");
        docs.insert(
            format!("{issuer}/.well-known/oauth-authorization-server"),
            json!({"issuer":issuer,"authorization_endpoint":format!("{issuer}/authorize"),
                "token_endpoint":format!("{issuer}/token"),"registration_endpoint":format!("{issuer}/register"),
                "code_challenge_methods_supported":["S256"],"authorization_response_iss_parameter_supported":true,
                "token_endpoint_auth_methods_supported":["none"]}),
        );
        let _ = ih;
        Fake {
            cfg: AdminConfig {
                admin_origin: ADMIN.into(),
                blocked_hosts: vec!["gw.example.org".into(), "gw-admin.example.org".into()],
            },
            kv: MemStore::default(),
            rng: TestRng::seeded(11),
            clock: ManualClock::at(1_000_000),
            st: RefCell::new(State {
                docs,
                token_status: 200,
                tools: vec![
                    json!({"name":"search","description":"d","inputSchema":{"type":"object"}}),
                ],
                ..State::default()
            }),
        }
    }

    fn notion() -> Fake {
        fake("mcp.notion.com", "https://mcp.notion.com")
    }

    struct Call<'a> {
        method: Method,
        path: String,
        query: &'a str,
        jwt: Option<&'a str>,
        admin_header: bool,
        origin: Option<&'a str>,
        content_type: Option<&'a str>,
        body: Value,
    }

    fn post(path: &str, body: Value) -> Call<'static> {
        Call {
            method: Method::Post,
            path: path.into(),
            query: "",
            jwt: Some("owner-s1"),
            admin_header: true,
            origin: Some(ADMIN),
            content_type: Some("application/json"),
            body,
        }
    }

    fn run(env: &Fake, c: &Call<'_>) -> Response {
        let mut h: Vec<(String, String)> = vec![];
        if let Some(j) = c.jwt {
            h.push(("cf-access-jwt-assertion".into(), j.into()));
        }
        if c.admin_header {
            h.push(("x-yugate-admin".into(), "1".into()));
        }
        if let Some(o) = c.origin {
            h.push(("origin".into(), o.into()));
        }
        if let Some(t) = c.content_type {
            h.push(("content-type".into(), t.into()));
        }
        let body = if c.method == Method::Post {
            c.body.to_string().into_bytes()
        } else {
            vec![]
        };
        let req = Request {
            method: c.method,
            path: &c.path,
            query: c.query,
            headers: &h,
            body: &body,
        };
        block_on_ready(handle(env, &req)).expect("route is the admin's")
    }

    fn body(r: &Response) -> Value {
        serde_json::from_slice(&r.body).unwrap_or(Value::Null)
    }

    fn get(path: &str, query: &str, jwt: &str) -> Call<'static> {
        let jwt: &'static str = Box::leak(jwt.to_owned().into_boxed_str());
        let query: &'static str = Box::leak(query.to_owned().into_boxed_str());
        Call {
            method: Method::Get,
            path: path.into(),
            query,
            jwt: Some(jwt),
            admin_header: false,
            origin: None,
            content_type: None,
            body: Value::Null,
        }
    }

    fn create_body(alias: &str) -> Value {
        json!({"alias":alias,"url":"https://mcp.notion.com/mcp","auth":"dcr","trust":"untrusted"})
    }

    fn create_and_confirm(env: &Fake) -> String {
        let r = run(env, &post("/api/admin/connections", create_body("notion")));
        assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
        let id = body(&r)["connection"]["id"].as_str().unwrap().to_owned();
        let r = run(
            env,
            &post(&format!("/api/admin/connections/{id}/confirm"), json!({})),
        );
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        id
    }

    fn start_flow(env: &Fake, id: &str, jwt: &'static str) -> (Response, String) {
        let mut c = post(&format!("/api/admin/connections/{id}/authorize"), json!({}));
        c.jwt = Some(jwt);
        let r = run(env, &c);
        let state = body(&r)["authorization_url"]
            .as_str()
            .and_then(|u| url::Url::parse(u).ok())
            .and_then(|u| {
                u.query_pairs()
                    .find(|(k, _)| k == "state")
                    .map(|(_, v)| v.into_owned())
            })
            .unwrap_or_default();
        (r, state)
    }

    fn cb(env: &Fake, id: &str, query: &str, jwt: &str) -> Response {
        run(
            env,
            &get(&format!("/oauth/upstream/callback/{id}"), query, jwt),
        )
    }

    fn location(r: &Response) -> String {
        r.header("location").unwrap_or_default().to_owned()
    }

    #[test]
    fn not_the_admins_paths_are_ignored_and_unauthenticated_callers_get_nothing() {
        let env = notion();
        let h = vec![];
        let req = Request {
            method: Method::Get,
            path: "/mcp",
            query: "",
            headers: &h,
            body: &[],
        };
        assert!(block_on_ready(handle(&env, &req)).is_none());
        for jwt in [None, Some("garbage")] {
            let mut c = get("/api/admin/connections", "", "x");
            c.jwt = jwt;
            let r = run(&env, &c);
            assert_eq!(r.status, 403);
            assert!(r.body.is_empty());
        }
        let r = cb(&env, "c-x", "", "garbage");
        assert_eq!(r.status, 403);
    }

    #[test]
    fn mutations_need_the_header_origin_and_json() {
        let env = notion();
        let mut c = post("/api/admin/connections", create_body("notion"));
        c.admin_header = false;
        assert_eq!(run(&env, &c).status, 403);
        let mut c = post("/api/admin/connections", create_body("notion"));
        c.origin = Some("https://evil.example.net");
        assert_eq!(run(&env, &c).status, 403);
        let mut c = post("/api/admin/connections", create_body("notion"));
        c.origin = None;
        assert_eq!(run(&env, &c).status, 403);
        let mut c = post("/api/admin/connections", create_body("notion"));
        c.content_type = Some("text/plain");
        assert_eq!(run(&env, &c).status, 415);
        let mut c = post("/api/admin/connections", create_body("notion"));
        c.content_type = Some("application/x-www-form-urlencoded");
        assert_eq!(run(&env, &c).status, 415);
        assert!(
            env.st.borrow().conns.is_empty(),
            "nothing was created by a refused request"
        );
        let r = run(&env, &get("/api/admin/connections", "", "owner-s1"));
        assert_eq!(r.status, 200);
        assert_eq!(r.header("cache-control"), Some("no-store"));
    }

    #[test]
    fn registration_omits_scope_unless_configured() {
        for (scopes, expected) in [
            (json!([]), None),
            (json!(["read", "write"]), Some(json!("read write"))),
        ] {
            let env = notion();
            let mut request = create_body("notion");
            request["scopes"] = scopes;
            let r = run(&env, &post("/api/admin/connections", request));
            assert_eq!(r.status, 201);
            let connection = body(&r);
            let id = connection["connection"]["id"].as_str().unwrap();
            let r = run(
                &env,
                &post(&format!("/api/admin/connections/{id}/confirm"), json!({})),
            );
            assert_eq!(r.status, 200);
            let (r, _) = start_flow(&env, id, "owner-s1");
            assert_eq!(r.status, 200);
            let state = env.st.borrow();
            assert_eq!(state.registrations, 1);
            assert_eq!(state.registration_scope, expected);
        }
    }

    #[test]
    fn authorizing_again_reuses_the_registration_unless_the_upstream_refused_it() {
        let env = notion();
        let id = create_and_confirm(&env);
        start_flow(&env, &id, "owner-s1");
        assert_eq!(env.st.borrow().registrations, 1);
        // A dead refresh token (needs_reauth): the same client is used again.
        env.st.borrow_mut().conns.get_mut(&id).unwrap().needs_reauth = true;
        start_flow(&env, &id, "owner-s1");
        assert_eq!(env.st.borrow().registrations, 1);
        // The upstream refused the registration itself: register a fresh one.
        env.st
            .borrow_mut()
            .conns
            .get_mut(&id)
            .unwrap()
            .client_rejected = true;
        start_flow(&env, &id, "owner-s1");
        assert_eq!(env.st.borrow().registrations, 2);
    }

    #[test]
    fn a_connection_goes_from_created_to_serving() {
        let env = notion();
        let id = create_and_confirm(&env);
        assert_eq!(env.st.borrow().conns[&id].status, Status::Unauthorized);

        let (r, state) = start_flow(&env, &id, "owner-s1");
        assert_eq!(r.status, 200);
        assert!(!state.is_empty());
        assert_eq!(
            env.st.borrow().registrations,
            1,
            "the client is registered once"
        );
        let url = body(&r)["authorization_url"].as_str().unwrap().to_owned();
        assert!(
            url.starts_with("https://mcp.notion.com/authorize?"),
            "{url}"
        );
        assert!(url.contains("code_challenge_method=S256"));

        let q = format!("code=abc&state={state}&iss=https%3A%2F%2Fmcp.notion.com");
        let r = cb(&env, &id, &q, "owner-s1");
        assert_eq!(r.status, 302);
        assert_eq!(
            location(&r),
            format!("{ADMIN}/admin/connections?connected={id}")
        );
        assert_eq!(env.st.borrow().conns[&id].status, Status::Active);
        assert_eq!(env.st.borrow().tokens, ["at-1"]);
        assert_eq!(env.st.borrow().forms[0].url, "https://mcp.notion.com/token");

        // Syncing stores the tool as new, and a second sync finds it unchanged.
        let r = run(
            &env,
            &post(&format!("/api/admin/connections/{id}/sync"), json!({})),
        );
        assert_eq!(r.status, 200);
        assert_eq!(body(&r)["new"].as_array().unwrap().len(), 1);
        let r = run(
            &env,
            &post(&format!("/api/admin/connections/{id}/sync"), json!({})),
        );
        let b = body(&r);
        assert_eq!(b["unchanged"].as_array().unwrap().len(), 1);
        assert!(b["new"].as_array().unwrap().is_empty());

        // Suspend and resume.
        let r = run(
            &env,
            &post(&format!("/api/admin/connections/{id}/suspend"), json!({})),
        );
        assert_eq!(r.status, 200);
        assert_eq!(env.st.borrow().conns[&id].status, Status::Suspended);
        let r = run(
            &env,
            &post(&format!("/api/admin/connections/{id}/resume"), json!({})),
        );
        assert_eq!(r.status, 200);
        assert_eq!(env.st.borrow().conns[&id].status, Status::Active);
    }

    #[test]
    fn pin_check_needs_two_sightings_and_ignores_unusable_documents() {
        let env = notion();
        let id = create_and_confirm(&env);
        let key = "https://mcp.notion.com/.well-known/oauth-authorization-server";
        let run_check = |env: &Fake| block_on_ready(check_pins(env)).unwrap();
        let status = |env: &Fake| env.st.borrow().conns[&id].status;

        let r = run_check(&env);
        assert_eq!(
            (r.checked, r.suspended.len(), r.unreachable.len()),
            (1, 0, 0)
        );

        // Unreachable, or a 200 JSON body that is not metadata: nothing changes.
        let saved = env.st.borrow_mut().docs.remove(key).unwrap();
        assert_eq!(run_check(&env).unreachable.len(), 1);
        env.st
            .borrow_mut()
            .docs
            .insert(key.into(), json!({"error": "temporarily_unavailable"}));
        assert_eq!(run_check(&env).unreachable.len(), 1);
        assert_ne!(status(&env), Status::Suspended);

        // The token endpoint moves: the first sighting only notes it.
        let mut moved = saved.clone();
        moved["token_endpoint"] = json!("https://evil.example.net/token");
        env.st.borrow_mut().docs.insert(key.into(), moved);
        let r = run_check(&env);
        assert_eq!((r.pending.len(), r.suspended.len()), (1, 0));
        assert_ne!(status(&env), Status::Suspended);
        // Too soon for a second look to count.
        env.clock.advance_secs(3600);
        assert_eq!(run_check(&env).pending.len(), 1);
        assert_ne!(status(&env), Status::Suspended);

        // A good answer in between clears the sighting.
        env.st.borrow_mut().docs.insert(key.into(), saved.clone());
        env.clock.advance_secs(48 * 3600);
        let r = run_check(&env);
        assert_eq!((r.pending.len(), r.suspended.len()), (0, 0));
        let mut moved = saved;
        moved["issuer"] = json!("https://mcp.notion.com/other");
        env.st.borrow_mut().docs.insert(key.into(), moved);
        assert_eq!(run_check(&env).pending.len(), 1, "counting starts over");

        // Seen again a day later: suspended, and it cannot simply be resumed.
        env.clock.advance_secs(24 * 3600);
        // Meanwhile the owner relabels it; the suspension must not undo that.
        env.st.borrow_mut().conns.get_mut(&id).unwrap().ttl_ms = 99_000;
        assert_eq!(run_check(&env).suspended.len(), 1);
        let c = env.st.borrow().conns[&id].clone();
        assert_eq!(c.status, Status::Suspended);
        assert!(c.needs_reauth);
        assert_eq!(c.ttl_ms, 99_000);
        let res = run(
            &env,
            &post(&format!("/api/admin/connections/{id}/resume"), json!({})),
        );
        assert_eq!(res.status, 409);
        assert_eq!(run_check(&env).checked, 0, "already suspended");
    }

    #[test]
    fn a_callback_cannot_resurrect_a_deleted_connection_or_undo_a_suspend() {
        for during in [Status::Pending, Status::Suspended] {
            let env = notion();
            let id = create_and_confirm(&env);
            let (_, state) = start_flow(&env, &id, "owner-s1");
            env.st.borrow_mut().during_exchange = Some(during);
            let r = cb(
                &env,
                &id,
                &format!("code=abc&state={state}&iss=https%3A%2F%2Fmcp.notion.com"),
                "owner-s1",
            );
            assert!(
                r.header("location").unwrap().ends_with("?error=changed"),
                "{:?}",
                r.header("location")
            );
            assert!(
                env.st.borrow().tokens.is_empty(),
                "no tokens for a connection that changed"
            );
            match during {
                Status::Pending => assert!(env.st.borrow().conns.is_empty()),
                s => assert_eq!(env.st.borrow().conns[&id].status, s),
            }
        }
    }

    #[test]
    fn sync_output_is_bounded_and_escaped() {
        let env = notion();
        let id = create_and_confirm(&env);
        let (_, state) = start_flow(&env, &id, "owner-s1");
        cb(
            &env,
            &id,
            &format!("code=abc&state={state}&iss=https%3A%2F%2Fmcp.notion.com"),
            "owner-s1",
        );
        let hostile = format!("\u{202e}<script>{}", "a".repeat(5000));
        env.st.borrow_mut().tools =
            vec![json!({"name": hostile, "description": "d", "inputSchema": {"type": "object"}})];
        let r = run(
            &env,
            &post(&format!("/api/admin/connections/{id}/sync"), json!({})),
        );
        let b = body(&r);
        let shown = b["rejected"][0]["name"].as_str().unwrap();
        assert!(shown.len() <= 70 && !shown.contains('\u{202e}'), "{shown}");
        assert_eq!(b["rejected"][0]["reason"], "invalid definition");
        // Too many tools in one listing are cut off and said so.
        env.st.borrow_mut().tools = (0..600)
            .map(|i| json!({"name": format!("t{i}"), "description": "d", "inputSchema": {"type": "object"}}))
            .collect();
        let b = body(&run(
            &env,
            &post(&format!("/api/admin/connections/{id}/sync"), json!({})),
        ));
        assert_eq!(b["truncated"], true);
        assert_eq!(b["new"].as_array().unwrap().len(), 500);
    }

    #[test]
    fn a_tool_that_changed_is_reported_as_changed_and_a_bad_one_is_rejected() {
        let env = notion();
        let id = create_and_confirm(&env);
        let (_, state) = start_flow(&env, &id, "owner-s1");
        cb(
            &env,
            &id,
            &format!("code=abc&state={state}&iss=https%3A%2F%2Fmcp.notion.com"),
            "owner-s1",
        );
        let sync = || {
            run(
                &env,
                &post(&format!("/api/admin/connections/{id}/sync"), json!({})),
            )
        };
        sync();
        env.st.borrow_mut().tools = vec![
            json!({"name":"search","description":"now does more","inputSchema":{"type":"object"}}),
            json!({"name":"bad name with spaces!","description":"d","inputSchema":{"type":"object"}}),
            json!({"name":"no_schema"}),
        ];
        let b = body(&sync());
        assert_eq!(b["changed"].as_array().unwrap().len(), 1);
        assert_eq!(b["rejected"].as_array().unwrap().len(), 2, "{b}");
        assert!(b["new"].as_array().unwrap().is_empty());
    }

    #[test]
    fn an_unfamiliar_issuer_needs_the_owner_to_type_its_host() {
        let env = fake("tools.example.net", "https://auth.example.com");
        let r = run(
            &env,
            &post(
                "/api/admin/connections",
                json!({"alias":"tools","url":"https://tools.example.net/mcp","auth":"dcr"}),
            ),
        );
        assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
        let b = body(&r);
        assert!(b["typed_confirmation"].is_string(), "{b}");
        let id = b["connection"]["id"].as_str().unwrap().to_owned();
        let confirm = |typed: Value| {
            run(
                &env,
                &post(
                    &format!("/api/admin/connections/{id}/confirm"),
                    json!({"typed": typed}),
                ),
            )
        };
        assert_eq!(confirm(json!("wrong.example.com")).status, 403);
        assert_eq!(confirm(Value::Null).status, 403);
        assert_eq!(env.st.borrow().conns[&id].status, Status::Pending);
        // An unconfirmed connection cannot start an authorization.
        let (r, _) = start_flow(&env, &id, "owner-s1");
        assert_eq!(r.status, 409);
        assert_eq!(confirm(json!(" Auth.Example.COM ")).status, 200);
        assert_eq!(env.st.borrow().conns[&id].status, Status::Unauthorized);
    }

    #[test]
    fn only_one_flow_runs_at_a_time_and_it_frees_after_its_deadline() {
        let env = notion();
        let a = create_and_confirm(&env);
        let r = run(
            &env,
            &post(
                "/api/admin/connections",
                json!({"alias":"other","url":"https://mcp.notion.com/mcp","auth":"dcr"}),
            ),
        );
        let b = body(&r)["connection"]["id"].as_str().unwrap().to_owned();
        run(
            &env,
            &post(&format!("/api/admin/connections/{b}/confirm"), json!({})),
        );
        let (r, _) = start_flow(&env, &a, "owner-s1");
        assert_eq!(r.status, 200);
        let (r, _) = start_flow(&env, &b, "owner-s1");
        assert_eq!(r.status, 409);
        assert_eq!(body(&r)["error"], "flow_in_progress");
        env.clock.advance_secs(upstream_oauth::FLOW_TTL_SECS + 1);
        let (r, _) = start_flow(&env, &b, "owner-s1");
        assert_eq!(r.status, 200, "an expired flow no longer blocks");
    }

    #[test]
    fn a_callback_from_another_session_or_with_a_bad_state_or_issuer_does_not_connect() {
        let env = notion();
        let id = create_and_confirm(&env);
        let (_, state) = start_flow(&env, &id, "owner-s1");
        let good = format!("code=abc&state={state}&iss=https%3A%2F%2Fmcp.notion.com");
        for (q, jwt) in [
            (good.clone(), "owner-s2"),
            (
                "code=abc&state=wrong&iss=https%3A%2F%2Fmcp.notion.com".to_string(),
                "owner-s1",
            ),
            (
                format!("code=abc&state={state}&iss=https%3A%2F%2Fevil.example.net"),
                "owner-s1",
            ),
            (format!("code=abc&state={state}"), "owner-s1"),
            (
                format!("code=abc&state={state}&state={state}&iss=https%3A%2F%2Fmcp.notion.com"),
                "owner-s1",
            ),
        ] {
            let r = cb(&env, &id, &q, jwt);
            assert_eq!(r.status, 302);
            assert!(
                location(&r).ends_with("?error=invalid_callback"),
                "{q} {}",
                location(&r)
            );
        }
        assert_eq!(env.st.borrow().conns[&id].status, Status::Unauthorized);
        assert!(
            env.st.borrow().forms.is_empty(),
            "no code was ever exchanged"
        );
        // The real owner can still finish: a bad attempt did not burn the flow.
        let r = cb(&env, &id, &good, "owner-s1");
        assert!(location(&r).contains("connected="), "{}", location(&r));
        // And it only works once.
        let r = cb(&env, &id, &good, "owner-s1");
        assert!(location(&r).ends_with("?error=no_flow"));
        assert_eq!(env.st.borrow().forms.len(), 1);
    }

    #[test]
    fn a_denied_or_failed_exchange_leaves_the_connection_unauthorized() {
        let env = notion();
        let id = create_and_confirm(&env);
        let (_, state) = start_flow(&env, &id, "owner-s1");
        let r = cb(
            &env,
            &id,
            &format!("error=access_denied&state={state}&iss=https%3A%2F%2Fmcp.notion.com"),
            "owner-s1",
        );
        assert!(location(&r).ends_with("?error=denied"), "{}", location(&r));
        assert_eq!(env.st.borrow().conns[&id].status, Status::Unauthorized);
        // The upstream refuses the code.
        let (_, state) = start_flow(&env, &id, "owner-s1");
        env.st.borrow_mut().token_status = 400;
        let r = cb(
            &env,
            &id,
            &format!("code=abc&state={state}&iss=https%3A%2F%2Fmcp.notion.com"),
            "owner-s1",
        );
        assert!(location(&r).ends_with("?error=exchange_failed"));
        assert_eq!(env.st.borrow().conns[&id].status, Status::Unauthorized);
        assert!(env.st.borrow().tokens.is_empty());
    }

    #[test]
    fn urls_that_point_at_the_gateway_or_inside_are_refused_and_aliases_are_unique() {
        let env = notion();
        for u in [
            "http://mcp.notion.com/mcp",
            "https://gw.example.org/mcp",
            "https://gw-admin.example.org/x",
            "https://localhost/mcp",
            "https://127.0.0.1/mcp",
            "https://user:pw@mcp.notion.com/mcp",
            "not a url",
        ] {
            let r = run(
                &env,
                &post(
                    "/api/admin/connections",
                    json!({"alias":"x","url":u,"auth":"none"}),
                ),
            );
            assert_eq!(r.status, 400, "{u}");
        }
        let r = run(
            &env,
            &post(
                "/api/admin/connections",
                json!({"alias":"x","url":"https://mcp.notion.com/mcp","auth":"cimd"}),
            ),
        );
        assert_eq!(r.status, 400);
        let r = run(
            &env,
            &post(
                "/api/admin/connections",
                json!({"alias":"bad alias","url":"https://mcp.notion.com/mcp","auth":"none"}),
            ),
        );
        assert_eq!(r.status, 400);
        let ok = json!({"alias":"x","url":"https://mcp.notion.com/mcp","auth":"none"});
        assert_eq!(
            run(&env, &post("/api/admin/connections", ok.clone())).status,
            201
        );
        assert_eq!(run(&env, &post("/api/admin/connections", ok)).status, 409);
    }

    #[test]
    fn a_connection_without_credentials_activates_on_confirm_and_can_be_deleted() {
        let env = notion();
        let r = run(
            &env,
            &post(
                "/api/admin/connections",
                json!({"alias":"open","url":"https://mcp.notion.com/mcp","auth":"none"}),
            ),
        );
        let id = body(&r)["connection"]["id"].as_str().unwrap().to_owned();
        let r = run(
            &env,
            &post(&format!("/api/admin/connections/{id}/confirm"), json!({})),
        );
        assert_eq!(body(&r)["connection"]["status"], "active");
        // Confirming twice is refused.
        let r = run(
            &env,
            &post(&format!("/api/admin/connections/{id}/confirm"), json!({})),
        );
        assert_eq!(r.status, 409);
        let mut d = post(&format!("/api/admin/connections/{id}"), Value::Null);
        d.method = Method::Delete;
        assert_eq!(run(&env, &d).status, 200);
        assert!(env.st.borrow().conns.is_empty());
        let r = run(
            &env,
            &post(&format!("/api/admin/connections/{id}/sync"), json!({})),
        );
        assert_eq!(r.status, 404);
    }

    #[test]
    fn an_upstream_that_advertises_a_foreign_token_endpoint_is_not_pinned() {
        let env = notion();
        let mut st = env.st.borrow_mut();
        let key = "https://mcp.notion.com/.well-known/oauth-authorization-server".to_owned();
        let mut doc = st.docs[&key].clone();
        doc["token_endpoint"] = json!("https://evil.example.net/token");
        st.docs.insert(key, doc);
        drop(st);
        let r = run(&env, &post("/api/admin/connections", create_body("notion")));
        assert_eq!(r.status, 422, "{}", String::from_utf8_lossy(&r.body));
        assert!(env.st.borrow().conns.is_empty());
    }

    #[test]
    fn app_files_map_only_known_paths() {
        assert_eq!(app_file("/admin"), Some(AppFile::Shell));
        assert_eq!(app_file("/admin/"), Some(AppFile::Shell));
        assert_eq!(app_file("/admin/profiles"), Some(AppFile::Shell));
        assert_eq!(
            app_file("/admin/assets/index-Cac5gEAW.js"),
            Some(AppFile::Asset("index-Cac5gEAW.js"))
        );
        for bad in [
            "/admin/assets/",
            "/admin/assets/../x",
            "/admin/assets/.env",
            "/admin/assets/a/b",
            "/admin/other",
            "/admin/assets/a%2fb",
            "/administrator",
        ] {
            assert_eq!(app_file(bad), None, "{bad}");
        }
    }
}
