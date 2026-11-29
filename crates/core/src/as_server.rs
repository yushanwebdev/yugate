//! The authorization server's HTTP surface (endpoints E1 to E9), as a pure
//! function of a request and an environment. The Worker adapter implements
//! [`AsEnv`] with D1, Durable Objects, Web Crypto and `fetch`; tests
//! implement it in memory, so the whole flow runs natively.

use serde_json::json;

use crate::{
    authorize::{self, AuthorizeError, Gateway, PageError, RawAuthorize},
    b64,
    client::{self, Allowlist, DcrClient},
    clock::Clock,
    consent::{self, ConsentError, Decision},
    family::RevokeReason,
    grant_ops::{self, GrantStores},
    grant_token::TokenKeys,
    metadata::{self, Urls},
    origin::{self, OriginDecision},
    pages::{self, ConsentView, ProfileChoice},
    ratelimit,
    rng::Rng,
    routes::{AuthClass, HostKind, Method, Resolution, RouteId, resolve},
    store::{CasOutcome, CasStore},
    token_endpoint::{self, Form},
};

pub struct Request<'a> {
    pub method: Method,
    pub path: &'a str,
    pub query: &'a str,
    /// Header names lowercase.
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
}

impl Request<'_> {
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub(crate) fn new(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            headers: vec![],
            body,
        }
    }

    pub(crate) fn with(mut self, k: &str, v: &str) -> Self {
        self.headers.push((k.to_owned(), v.to_owned()));
        self
    }

    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub(crate) fn json(status: u16, v: &serde_json::Value) -> Self {
        Self::new(status, v.to_string().into_bytes())
            .with("Content-Type", "application/json")
            .with("X-Content-Type-Options", "nosniff")
    }

    fn page(status: u16, html: String) -> Self {
        let mut r = Self::new(status, html.into_bytes());
        for (k, v) in pages::HEADERS {
            r = r.with(k, v);
        }
        r
    }

    fn redirect(location: &str) -> Self {
        Self::new(302, vec![])
            .with("Location", location)
            .with("Cache-Control", "no-store")
            .with("Referrer-Policy", "no-referrer")
    }

    pub(crate) fn empty(status: u16) -> Self {
        Self::new(status, vec![]).with("Cache-Control", "no-store")
    }

    pub(crate) fn no_store(self) -> Self {
        self.with("Cache-Control", "no-store")
            .with("Pragma", "no-cache")
    }
}

#[derive(Debug, Clone)]
pub struct Profile {
    pub name: String,
    pub version: u32,
    pub description: String,
}

pub struct AsConfig {
    pub urls: Urls,
    pub keys: TokenKeys,
    pub csrf_key: Vec<u8>,
    pub allowlist: Allowlist,
    /// Hostnames the gateway must never fetch (its own, C26).
    pub blocked_hosts: Vec<String>,
}

#[allow(async_fn_in_trait)]
pub trait AsEnv {
    type Kv: CasStore;
    type Grants: GrantStores;
    type Clk: Clock;
    type R: Rng;

    fn config(&self) -> &AsConfig;
    fn kv(&self) -> &Self::Kv;
    fn grants(&self) -> &Self::Grants;
    fn clock(&self) -> &Self::Clk;
    fn rng(&self) -> &Self::R;

    /// Verify the Cloudflare Access assertion for the consent application:
    /// signature against the team's keys, then [`crate::access_jwt::check_claims`].
    async fn verify_access(&self, jwt: &str) -> bool;
    /// Fetch a CIMD through the outbound wrapper (C26): GET, no redirects,
    /// streamed 5 KB cap, deadline. Errors are not cached.
    async fn fetch_cimd(&self, url: &str) -> Result<Vec<u8>, ()>;
    /// The profiles the owner may choose from, current versions.
    async fn profiles(&self) -> Result<Vec<Profile>, ()>;
}

/// Serve a gateway-host request if it belongs to the authorization server.
/// `None` means "not mine" (MCP, admin, unknown): the adapter continues.
pub async fn handle<E: AsEnv>(env: &E, req: &Request<'_>) -> Option<Response> {
    let route = match resolve(HostKind::Gateway, req.method, req.path) {
        Resolution::Route(r) => r,
        Resolution::NotFound | Resolution::MethodNotAllowed => return None,
    };
    let cors = matches!(
        route.id,
        RouteId::ProtectedResourceMetadata
            | RouteId::ProtectedResourceMetadataRoot
            | RouteId::AuthorizationServerMetadata
            | RouteId::Token
            | RouteId::Register
            | RouteId::Revoke
    );
    if req.method == Method::Options {
        return cors.then(preflight);
    }
    let resp = match route.id {
        RouteId::ProtectedResourceMetadata | RouteId::ProtectedResourceMetadataRoot => {
            Response::json(200, &metadata::protected_resource(&env.config().urls))
                .with("Cache-Control", "public, max-age=300")
        }
        RouteId::AuthorizationServerMetadata => {
            Response::json(200, &metadata::authorization_server(&env.config().urls))
                .with("Cache-Control", "public, max-age=300")
        }
        RouteId::Authorize => {
            debug_assert_eq!(route.auth, AuthClass::AccessConsent);
            authorize_get(env, req).await
        }
        RouteId::AuthorizeConsent => consent_post(env, req).await,
        RouteId::Token => token_post(env, req).await,
        RouteId::Register => register_post(env, req).await,
        RouteId::Revoke => revoke_post(env, req).await,
        _ => return None,
    };
    Some(if cors { with_cors(resp) } else { resp })
}

fn with_cors(r: Response) -> Response {
    r.with("Access-Control-Allow-Origin", "*")
        .with("Access-Control-Expose-Headers", "WWW-Authenticate")
}

fn preflight() -> Response {
    with_cors(
        Response::empty(204)
            .with("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            .with(
                "Access-Control-Allow-Headers",
                "Content-Type, Authorization, MCP-Protocol-Version, Mcp-Method, Mcp-Name",
            )
            .with("Access-Control-Max-Age", "600"),
    )
}

fn oauth_error(status: u16, code: &str) -> Response {
    Response::json(status, &json!({"error": code})).no_store()
}

async fn access_ok<E: AsEnv>(env: &E, req: &Request<'_>) -> bool {
    match req.header("cf-access-jwt-assertion") {
        Some(j) => env.verify_access(j).await,
        None => false,
    }
}

fn single<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let mut it = pairs.iter().filter(|(k, _)| k == name);
    match (it.next(), it.next()) {
        (Some((_, v)), None) => Some(v.as_str()),
        _ => None,
    }
}

struct ResolvedClient {
    redirect_uris: Vec<String>,
    name: String,
    doc_hash: Option<String>,
}

enum ClientFail {
    NotAllowed,
    Unavailable,
}

async fn resolve_client<E: AsEnv>(env: &E, client_id: &str) -> Result<ResolvedClient, ClientFail> {
    let cfg = env.config();
    let blocked: Vec<&str> = cfg.blocked_hosts.iter().map(String::as_str).collect();
    if client::is_dcr_id(client_id) {
        let row = env
            .kv()
            .get(&client::dcr_key(client_id))
            .await
            .map_err(|_| ClientFail::Unavailable)?
            .ok_or(ClientFail::NotAllowed)?;
        let c: DcrClient =
            serde_json::from_slice(&row.value).map_err(|_| ClientFail::NotAllowed)?;
        if !c.approved {
            return Err(ClientFail::NotAllowed);
        }
        return Ok(ResolvedClient {
            redirect_uris: c.redirect_uris,
            name: c.client_name,
            doc_hash: None,
        });
    }
    // Allowlist first, so an unknown host never causes an outbound fetch (T11).
    if !client::is_cimd_client_id(client_id, &blocked) || !cfg.allowlist.allows(client_id) {
        return Err(ClientFail::NotAllowed);
    }
    let body = env
        .fetch_cimd(client_id)
        .await
        .map_err(|()| ClientFail::Unavailable)?;
    let doc = client::parse_cimd(client_id, &body).map_err(|_| ClientFail::NotAllowed)?;
    Ok(ResolvedClient {
        redirect_uris: doc.redirect_uris,
        name: doc.client_name,
        doc_hash: Some(doc.document_hash),
    })
}

async fn authorize_get<E: AsEnv>(env: &E, req: &Request<'_>) -> Response {
    if !access_ok(env, req).await {
        return Response::empty(403);
    }
    if let Some(r) = throttle(env, req, "authorize", AUTHORIZE_LIMIT, false).await {
        return r;
    }
    let q: Vec<(String, String)> = url::form_urlencoded::parse(req.query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let raw = RawAuthorize {
        response_type: single(&q, "response_type"),
        client_id: single(&q, "client_id"),
        redirect_uri: single(&q, "redirect_uri"),
        state: single(&q, "state"),
        code_challenge: single(&q, "code_challenge"),
        code_challenge_method: single(&q, "code_challenge_method"),
        scope: single(&q, "scope"),
        resource: q
            .iter()
            .filter(|(k, _)| k == "resource")
            .map(|(_, v)| v.as_str())
            .collect(),
    };
    let Some(client_id) = raw.client_id.filter(|c| !c.is_empty()) else {
        return Response::page(400, pages::invalid_request());
    };
    let c = match resolve_client(env, client_id).await {
        Ok(c) => c,
        Err(ClientFail::NotAllowed) => {
            return Response::page(
                403,
                pages::notice(
                    "App not allowed",
                    "This app is not on your allowlist. Add it in the admin app first.",
                ),
            );
        }
        Err(ClientFail::Unavailable) => {
            return Response::page(
                503,
                pages::notice("Try again", "The app's details could not be loaded."),
            );
        }
    };
    let cfg = env.config();
    let mcp = cfg.urls.mcp();
    let mut v = match authorize::validate(&raw, &c.redirect_uris, &Gateway { mcp_url: &mcp }) {
        Ok(v) => v,
        Err(AuthorizeError::Page(
            PageError::MissingClient
            | PageError::MissingRedirect
            | PageError::RedirectNotRegistered,
        )) => return Response::page(400, pages::invalid_request()),
        Err(AuthorizeError::Redirect {
            redirect_uri,
            state,
            error,
        }) => {
            return match authorize::response_url(
                &redirect_uri,
                &[("error", error)],
                state.as_deref(),
                &cfg.urls.issuer,
            ) {
                Some(u) => Response::redirect(&u),
                None => Response::page(400, pages::invalid_request()),
            };
        }
    };
    let repeated = q
        .iter()
        .enumerate()
        .any(|(i, (k, _))| k != "resource" && q[..i].iter().any(|(p, _)| p == k));
    if repeated {
        return match authorize::response_url(
            &v.redirect_uri,
            &[("error", "invalid_request")],
            None,
            &cfg.urls.issuer,
        ) {
            Some(u) => Response::redirect(&u),
            None => Response::page(400, pages::invalid_request()),
        };
    }
    v.client_doc_hash = c.doc_hash;
    let Ok(id) = consent::create(env.kv(), env.clock(), env.rng(), &v).await else {
        return Response::page(503, pages::notice("Try again", "Temporarily unavailable."));
    };
    let Ok(profiles) = env.profiles().await else {
        return Response::page(503, pages::notice("Try again", "Temporarily unavailable."));
    };
    let choices: Vec<ProfileChoice<'_>> = profiles
        .iter()
        .map(|p| ProfileChoice {
            name: &p.name,
            version: p.version,
            description: &p.description,
        })
        .collect();
    let host = client::client_id_host(&v.client_id).unwrap_or_else(|| "(registered client)".into());
    let csrf = consent::csrf_token(&cfg.csrf_key, &id, &v.client_id);
    let cookie = consent::consent_cookie(&cfg.csrf_key, &id, &v.client_id);
    let html = pages::consent(&ConsentView {
        request_id: &id,
        csrf: &csrf,
        client_name: &c.name,
        client_id: &v.client_id,
        client_host: &host,
        redirect_uri: &v.redirect_uri,
        ignored_scopes: &v.ignored_scopes,
        profiles: &choices,
    });
    Response::page(200, html).with("Set-Cookie", &consent::set_cookie_header(&cookie))
}

async fn consent_post<E: AsEnv>(env: &E, req: &Request<'_>) -> Response {
    if !access_ok(env, req).await {
        return Response::empty(403);
    }
    if let Some(r) = throttle(env, req, "authorize", AUTHORIZE_LIMIT, false).await {
        return r;
    }
    let cfg = env.config();
    if origin::check_consent(
        req.header("origin"),
        req.header("sec-fetch-site"),
        &cfg.urls.issuer,
    ) == OriginDecision::Deny
    {
        return Response::page(403, pages::invalid_request());
    }
    if !is_form(req) {
        return Response::page(400, pages::invalid_request());
    }
    let Ok(form) = Form::parse(req.body) else {
        return Response::page(400, pages::invalid_request());
    };
    let (Some(id), Some(csrf)) = (form.get("request_id"), form.get("csrf")) else {
        return Response::page(400, pages::invalid_request());
    };
    let pending = match consent::peek(env.kv(), env.clock(), id).await {
        Ok(p) => p,
        Err(ConsentError::AlreadyUsed) => return Response::page(200, pages::already_handled()),
        Err(ConsentError::Expired) => return Response::page(410, pages::expired()),
        Err(ConsentError::Unknown) => return Response::page(400, pages::invalid_request()),
        Err(ConsentError::Store(_)) => {
            return Response::page(503, pages::notice("Try again", "Temporarily unavailable."));
        }
    };
    let a = &pending.authorize;
    let cookie_ok = req
        .header("cookie")
        .and_then(consent::cookie_from_header)
        .is_some_and(|c| consent::verify_consent_cookie(&cfg.csrf_key, id, &a.client_id, c));
    if !cookie_ok || !consent::verify_csrf(&cfg.csrf_key, id, &a.client_id, csrf) {
        return Response::page(403, pages::invalid_request());
    }
    let Some(decision) = form.get("decision").and_then(consent::parse_decision) else {
        return Response::page(400, pages::invalid_request());
    };
    let chosen = if decision == Decision::Approve {
        let Ok(profiles) = env.profiles().await else {
            return Response::page(503, pages::notice("Try again", "Temporarily unavailable."));
        };
        let pick = form.get("profile").and_then(|p| {
            profiles
                .iter()
                .find(|x| format!("{}@{}", x.name, x.version) == p)
        });
        let Some(p) = pick else {
            // Nothing is consumed, so the owner can choose and submit again.
            return Response::page(
                400,
                pages::notice(
                    "Choose a profile",
                    "Go back and choose a profile before approving.",
                ),
            );
        };
        Some((p.name.clone(), p.version))
    } else {
        None
    };
    let req_rec = match consent::take(env.kv(), env.clock(), id).await {
        Ok(r) => r,
        Err(ConsentError::AlreadyUsed) => return Response::page(200, pages::already_handled()),
        Err(ConsentError::Expired) => return Response::page(410, pages::expired()),
        Err(ConsentError::Unknown) => return Response::page(400, pages::invalid_request()),
        Err(ConsentError::Store(_)) => {
            return Response::page(503, pages::notice("Try again", "Temporarily unavailable."));
        }
    };
    let clear = format!(
        "{}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0",
        consent::COOKIE_NAME
    );
    let a = &req_rec.authorize;
    let target = match chosen {
        None => authorize::response_url(
            &a.redirect_uri,
            &[("error", "access_denied")],
            a.state.as_deref(),
            &cfg.urls.issuer,
        ),
        Some((name, version)) => {
            let Ok(code) =
                consent::approve(env.kv(), env.clock(), env.rng(), &req_rec, &name, version).await
            else {
                return Response::page(503, pages::notice("Try again", "Temporarily unavailable."));
            };
            authorize::response_url(
                &a.redirect_uri,
                &[("code", &code)],
                a.state.as_deref(),
                &cfg.urls.issuer,
            )
        }
    };
    match target {
        Some(u) => Response::redirect(&u).with("Set-Cookie", &clear),
        None => Response::page(400, pages::invalid_request()),
    }
}

/// The media type, ignoring parameters and case, equals `want` exactly.
fn media_is(req: &Request<'_>, want: &str) -> bool {
    req.header("content-type")
        .and_then(|c| c.split(';').next())
        .is_some_and(|t| t.trim().eq_ignore_ascii_case(want))
}

fn is_form(req: &Request<'_>) -> bool {
    media_is(req, "application/x-www-form-urlencoded")
}

/// The caller's address as Cloudflare reports it, or `unknown` (one shared bucket).
/// An IPv6 address is cut to its /64, the usual allocation to one subscriber, so
/// rotating inside a prefix does not buy a fresh bucket.
fn caller(req: &Request<'_>) -> String {
    let Some(ip) = req.header("cf-connecting-ip").filter(|ip| {
        !ip.is_empty()
            && ip.len() <= 45
            && ip
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
    }) else {
        return "unknown".to_owned();
    };
    let ip = ip.to_ascii_lowercase();
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        Ok(std::net::IpAddr::V4(_)) => ip,
        Err(_) => "unknown".to_owned(),
    }
}

/// Per-address flood limits (C35, T18). The numbers are far above anything a real
/// client does (a refresh an hour, one consent a login). The buckets are per
/// address, which is modest isolation: claude.ai calls from shared egress
/// addresses, so another user of the same connector can use up this gateway's
/// share for that address. That is accepted for a personal gateway (DD9).
const TOKEN_LIMIT: (u32, u64) = (120, 60);
const REVOKE_LIMIT: (u32, u64) = (60, 60);
const AUTHORIZE_LIMIT: (u32, u64) = (60, 60);
const REGISTER_PER_ADDRESS: (u32, u64) = (10, 3600);
/// `/register` also has a global ceiling: a distributed flood cannot fill the table.
const REGISTER_GLOBAL: (u32, u64) = (200, 3600);

/// `Some(response)` when the caller is over a limit or the store is down.
async fn throttle<E: AsEnv>(
    env: &E,
    req: &Request<'_>,
    bucket: &str,
    (limit, window): (u32, u64),
    json_error: bool,
) -> Option<Response> {
    let key = format!("{bucket}:{}", caller(req));
    let refuse = |status: u16, code: &str, retry: u64| {
        let r = if json_error {
            oauth_error(status, code)
        } else {
            Response::new(status, b"Too many requests. Try again later.".to_vec())
                .with("Content-Type", "text/plain; charset=utf-8")
                .no_store()
        };
        if status == 429 {
            r.with("Retry-After", &retry.to_string())
        } else {
            r
        }
    };
    match ratelimit::hit_for(env.kv(), env.clock(), &key, limit, window).await {
        Ok(Ok(())) => None,
        Ok(Err(retry)) => Some(refuse(429, "temporarily_unavailable", retry)),
        Err(_) => Some(refuse(503, "server_error", 0)),
    }
}

async fn token_post<E: AsEnv>(env: &E, req: &Request<'_>) -> Response {
    if let Some(r) = throttle(env, req, "token", TOKEN_LIMIT, true).await {
        return r;
    }
    if !is_form(req) {
        return oauth_error(400, "invalid_request");
    }
    let Ok(form) = Form::parse(req.body) else {
        return oauth_error(400, "invalid_request");
    };
    let cfg = env.config();
    let mcp = cfg.urls.mcp();
    let ctx = token_endpoint::Ctx {
        codes: env.kv(),
        grants: env.grants(),
        keys: &cfg.keys,
        clock: env.clock(),
        rng: env.rng(),
        mcp_url: &mcp,
    };
    let r = token_endpoint::handle(&ctx, &form).await;
    Response::new(r.status, r.body.into_bytes())
        .with("Content-Type", "application/json")
        .no_store()
}

async fn register_post<E: AsEnv>(env: &E, req: &Request<'_>) -> Response {
    if !media_is(req, "application/json") {
        return oauth_error(400, "invalid_client_metadata");
    }
    if let Some(r) = throttle(env, req, "register", REGISTER_PER_ADDRESS, true).await {
        return r;
    }
    match ratelimit::hit_for(
        env.kv(),
        env.clock(),
        "register",
        REGISTER_GLOBAL.0,
        REGISTER_GLOBAL.1,
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(retry)) => {
            return oauth_error(429, "temporarily_unavailable")
                .with("Retry-After", &retry.to_string());
        }
        Err(_) => return oauth_error(503, "server_error"),
    }
    let dcr = match client::parse_dcr(req.body) {
        Ok(d) => d,
        Err(client::DcrError::BadRedirectUri) => return oauth_error(400, "invalid_redirect_uri"),
        Err(_) => return oauth_error(400, "invalid_client_metadata"),
    };
    let id = format!(
        "{}{}",
        client::DCR_PREFIX,
        b64::encode(&env.rng().bytes::<16>())
    );
    let rec = DcrClient {
        redirect_uris: dcr.redirect_uris.clone(),
        client_name: dcr.client_name.clone(),
        approved: false,
        created_at: env.clock().now().0,
    };
    let value = serde_json::to_vec(&rec).expect("serializes");
    match env
        .kv()
        .compare_and_swap(&client::dcr_key(&id), None, value)
        .await
    {
        Ok(CasOutcome::Written(_)) => {}
        _ => return oauth_error(503, "server_error"),
    }
    Response::json(
        201,
        &json!({
            "client_id": id,
            "client_id_issued_at": env.clock().now().0 / 1000,
            "client_name": dcr.client_name,
            "redirect_uris": dcr.redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        }),
    )
    .no_store()
}

async fn revoke_post<E: AsEnv>(env: &E, req: &Request<'_>) -> Response {
    if let Some(r) = throttle(env, req, "revoke", REVOKE_LIMIT, true).await {
        return r;
    }
    if !is_form(req) {
        return oauth_error(400, "invalid_request");
    }
    let Ok(form) = Form::parse(req.body) else {
        return oauth_error(400, "invalid_request");
    };
    let Some(raw) = form.get("token") else {
        return oauth_error(400, "invalid_request");
    };
    let cfg = env.config();
    // RFC 7009 §2.2: an unknown, expired or malformed token is not an error.
    let ok = Response::empty(200).no_store();
    let token = crate::token::DownstreamToken::from_presented(raw.to_owned());
    let Some(claims) = cfg.keys.verify(&token) else {
        return ok;
    };
    let store = env.grants().for_family(&claims.family);
    if let Some(cid) = form.get("client_id") {
        match grant_ops::get(&store).await {
            Ok(Some(f)) if f.client_id == cid => {}
            Ok(_) => return ok,
            Err(_) => return oauth_error(503, "server_error"),
        }
    }
    match grant_ops::revoke(&store, env.clock(), RevokeReason::ClientRevoked).await {
        Ok(_) => ok,
        Err(_) => oauth_error(503, "server_error"),
    }
}
