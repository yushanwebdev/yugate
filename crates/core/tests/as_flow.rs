//! The whole authorization-server flow through the real router with an
//! in-memory environment: discovery, consent, code exchange, refresh
//! rotation and replay (A6), revocation, registration, and the hostile cases.

use std::cell::{Cell, RefCell};

use serde_json::Value;
use yugate_core::{
    as_server::{self, AsConfig, AsEnv, Profile, Request, Response},
    client::Allowlist,
    clock::ManualClock,
    grant_ops::MemGrants,
    grant_token::TokenKeys,
    metadata::Urls,
    rng::TestRng,
    routes::Method,
    store::{MemStore, block_on_ready as run},
};

const GW: &str = "gw.example.org";
const ORIGIN: &str = "https://gw.example.org";
const CLIENT: &str = "https://claude.ai/oauth/mcp-oauth-client-metadata";
const REDIRECT: &str = "https://claude.ai/api/mcp/auth_callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

struct Env {
    cfg: AsConfig,
    kv: MemStore,
    grants: MemGrants,
    clock: ManualClock,
    rng: TestRng,
    cimd: RefCell<Option<Vec<u8>>>,
    fetches: Cell<u32>,
}

impl Env {
    fn new() -> Self {
        let doc = serde_json::json!({
            "client_id": CLIENT, "client_name": "Claude",
            "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
        });
        Self {
            cfg: AsConfig {
                urls: Urls::new(GW),
                keys: TokenKeys::new("k1", vec![("k1".into(), vec![9u8; 32])]).unwrap(),
                csrf_key: vec![5u8; 32],
                allowlist: Allowlist::new(["claude.ai"]),
                blocked_hosts: vec![GW.into()],
            },
            kv: MemStore::default(),
            grants: MemGrants::default(),
            clock: ManualClock::at(2_000_000_000_000),
            rng: TestRng::seeded(42),
            cimd: RefCell::new(Some(doc.to_string().into_bytes())),
            fetches: Cell::new(0),
        }
    }
}

impl AsEnv for Env {
    type Kv = MemStore;
    type Grants = MemGrants;
    type Clk = ManualClock;
    type R = TestRng;
    fn config(&self) -> &AsConfig {
        &self.cfg
    }
    fn kv(&self) -> &MemStore {
        &self.kv
    }
    fn grants(&self) -> &MemGrants {
        &self.grants
    }
    fn clock(&self) -> &ManualClock {
        &self.clock
    }
    fn rng(&self) -> &TestRng {
        &self.rng
    }
    async fn verify_access(&self, jwt: &str) -> bool {
        jwt == "owner"
    }
    async fn fetch_cimd(&self, _url: &str) -> Result<Vec<u8>, ()> {
        self.fetches.set(self.fetches.get() + 1);
        self.cimd.borrow().clone().ok_or(())
    }
    async fn profiles(&self) -> Result<Vec<Profile>, ()> {
        Ok(vec![
            Profile {
                name: "work".into(),
                version: 3,
                description: "d".into(),
            },
            Profile {
                name: "read".into(),
                version: 1,
                description: String::new(),
            },
        ])
    }
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn call(
    env: &Env,
    method: Method,
    path: &str,
    query: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Response {
    let hs: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    run(as_server::handle(
        env,
        &Request {
            method,
            path,
            query,
            headers: &hs,
            body: body.as_bytes(),
        },
    ))
    .expect("route is the authorization server's")
}

fn authorize_query(extra: &str) -> String {
    format!(
        "response_type=code&client_id={}&redirect_uri={}&state=st1&code_challenge={CHALLENGE}&code_challenge_method=S256&scope=mcp+mcp%3Aextra&resource={}{extra}",
        enc(CLIENT),
        enc(REDIRECT),
        enc(&format!("{ORIGIN}/mcp"))
    )
}

fn text(r: &Response) -> String {
    String::from_utf8(r.body.clone()).unwrap()
}
fn json(r: &Response) -> Value {
    serde_json::from_slice(&r.body).unwrap()
}

fn input_value(html: &str, name: &str) -> String {
    let at = html.find(&format!("name=\"{name}\" value=\"")).expect(name);
    let rest = &html[at + name.len() + 15..];
    rest[..rest.find('"').unwrap()].to_owned()
}

struct Consent {
    id: String,
    csrf: String,
    cookie: String,
}

fn open_consent(env: &Env) -> Consent {
    let r = call(
        env,
        Method::Get,
        "/authorize",
        &authorize_query(""),
        &[("cf-access-jwt-assertion", "owner")],
        "",
    );
    assert_eq!(r.status, 200, "{}", text(&r));
    let html = text(&r);
    let set = r.header("set-cookie").unwrap().to_owned();
    assert!(set.starts_with("__Host-yugate_consent="));
    Consent {
        id: input_value(&html, "request_id"),
        csrf: input_value(&html, "csrf"),
        cookie: set.split(';').next().unwrap().to_owned(),
    }
}

fn submit(
    env: &Env,
    c: &Consent,
    decision: &str,
    profile: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> Response {
    let mut body = format!(
        "request_id={}&csrf={}&decision={decision}",
        c.id,
        enc(&c.csrf)
    );
    if let Some(p) = profile {
        body += &format!("&profile={}", enc(p));
    }
    let mut h = vec![
        ("cf-access-jwt-assertion", "owner"),
        ("content-type", "application/x-www-form-urlencoded"),
        ("origin", ORIGIN),
        ("cookie", c.cookie.as_str()),
    ];
    h.extend_from_slice(extra_headers);
    call(env, Method::Post, "/authorize/consent", "", &h, &body)
}

fn code_from(r: &Response) -> String {
    assert_eq!(r.status, 302, "{}", text(r));
    let u = url::Url::parse(r.header("location").unwrap()).unwrap();
    let q: Vec<_> = u.query_pairs().into_owned().collect();
    assert!(q.contains(&("state".into(), "st1".into())));
    assert!(
        q.contains(&("iss".into(), ORIGIN.into())),
        "iss on every response"
    );
    q.into_iter().find(|(k, _)| k == "code").expect("code").1
}

fn token(env: &Env, body: &str) -> Response {
    call(
        env,
        Method::Post,
        "/token",
        "",
        &[("content-type", "application/x-www-form-urlencoded")],
        body,
    )
}

fn exchange(env: &Env, code: &str) -> Response {
    token(
        env,
        &format!(
            "grant_type=authorization_code&code={code}&client_id={}&redirect_uri={}&code_verifier={VERIFIER}&resource={}",
            enc(CLIENT),
            enc(REDIRECT),
            enc(&format!("{ORIGIN}/mcp"))
        ),
    )
}

fn refresh(env: &Env, rt: &str) -> Response {
    token(
        env,
        &format!(
            "grant_type=refresh_token&refresh_token={rt}&client_id={}",
            enc(CLIENT)
        ),
    )
}

fn login(env: &Env) -> Value {
    let c = open_consent(env);
    let r = submit(env, &c, "approve", Some("work@3"), &[]);
    let t = exchange(env, &code_from(&r));
    assert_eq!(t.status, 200, "{}", text(&t));
    json(&t)
}

#[test]
fn discovery_documents_and_cors() {
    let env = Env::new();
    for p in [
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-protected-resource",
    ] {
        let r = call(&env, Method::Get, p, "", &[], "");
        assert_eq!(r.status, 200);
        assert_eq!(json(&r)["resource"], format!("{ORIGIN}/mcp"));
        assert_eq!(r.header("access-control-allow-origin"), Some("*"));
    }
    let r = call(
        &env,
        Method::Get,
        "/.well-known/oauth-authorization-server",
        "",
        &[],
        "",
    );
    let d = json(&r);
    assert_eq!(d["issuer"], ORIGIN);
    assert_eq!(d["client_id_metadata_document_supported"], true);
    assert_eq!(
        d["code_challenge_methods_supported"],
        serde_json::json!(["S256"])
    );
    // preflight on a metadata path and /token
    for p in [
        "/.well-known/oauth-authorization-server",
        "/token",
        "/register",
    ] {
        let r = call(&env, Method::Options, p, "", &[], "");
        assert_eq!(r.status, 204);
        assert_eq!(r.header("access-control-allow-origin"), Some("*"));
    }
    // No CORS on consent: the preflight is not answered here.
    let hs: Vec<(String, String)> = vec![];
    assert!(
        run(as_server::handle(
            &env,
            &Request {
                method: Method::Options,
                path: "/authorize/consent",
                query: "",
                headers: &hs,
                body: b""
            }
        ))
        .is_none()
    );
}

#[test]
fn full_flow_login_refresh_and_a6_replay() {
    let env = Env::new();
    let t = login(&env);
    assert_eq!(t["token_type"], "Bearer");
    let rt1 = t["refresh_token"].as_str().unwrap().to_owned();
    // The consent record showed the profile choice and the grant carries it.
    let second = json(&refresh(&env, &rt1));
    let rt2 = second["refresh_token"].as_str().unwrap().to_owned();
    // Response lost; the client retries rt1 within the hour and gets a new token.
    env.clock.advance_secs(30);
    let third = refresh(&env, &rt1);
    assert_eq!(third.status, 200);
    assert_eq!(third.header("cache-control"), Some("no-store"));
    let rt3 = json(&third)["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(rt2, rt3);
    // Presenting the lost one revokes the family; so does everything else after.
    assert_eq!(refresh(&env, &rt2).status, 400);
    assert_eq!(json(&refresh(&env, &rt3))["error"], "invalid_grant");
    assert_eq!(json(&refresh(&env, &rt1))["error"], "invalid_grant");
}

#[test]
fn refresh_replay_after_window_revokes() {
    let env = Env::new();
    let rt1 = login(&env)["refresh_token"].as_str().unwrap().to_owned();
    let rt2 = json(&refresh(&env, &rt1))["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();
    env.clock.advance_secs(3601);
    assert_eq!(json(&refresh(&env, &rt1))["error"], "invalid_grant");
    assert_eq!(json(&refresh(&env, &rt2))["error"], "invalid_grant");
}

#[test]
fn access_is_required_for_authorize_and_consent() {
    let env = Env::new();
    for h in [vec![], vec![("cf-access-jwt-assertion", "stranger")]] {
        let r = call(
            &env,
            Method::Get,
            "/authorize",
            &authorize_query(""),
            &h,
            "",
        );
        assert_eq!(r.status, 403);
        assert!(r.body.is_empty());
    }
    assert_eq!(env.fetches.get(), 0, "no fetch before the Access check");
    let c = open_consent(&env);
    let mut h = vec![
        ("content-type", "application/x-www-form-urlencoded"),
        ("origin", ORIGIN),
        ("cookie", c.cookie.as_str()),
    ];
    let body = format!(
        "request_id={}&csrf={}&decision=approve&profile=work%403",
        c.id,
        enc(&c.csrf)
    );
    assert_eq!(
        call(&env, Method::Post, "/authorize/consent", "", &h, &body).status,
        403
    );
    h.push(("cf-access-jwt-assertion", "stranger"));
    assert_eq!(
        call(&env, Method::Post, "/authorize/consent", "", &h, &body).status,
        403
    );
}

#[test]
fn consent_rejects_csrf_cookie_and_origin_problems_without_consuming() {
    let env = Env::new();
    let c = open_consent(&env);
    // wrong csrf
    let bad = Consent {
        id: c.id.clone(),
        csrf: "AAAA".into(),
        cookie: c.cookie.clone(),
    };
    assert_eq!(
        submit(&env, &bad, "approve", Some("work@3"), &[]).status,
        403
    );
    // missing cookie / someone else's cookie
    let nocookie = Consent {
        id: c.id.clone(),
        csrf: c.csrf.clone(),
        cookie: "x=y".into(),
    };
    assert_eq!(
        submit(&env, &nocookie, "approve", Some("work@3"), &[]).status,
        403
    );
    let other = open_consent(&env);
    let swapped = Consent {
        id: c.id.clone(),
        csrf: c.csrf.clone(),
        cookie: other.cookie.clone(),
    };
    assert_eq!(
        submit(&env, &swapped, "approve", Some("work@3"), &[]).status,
        403
    );
    // wrong origin; null origin without same-origin; absent origin
    for (o, sfs) in [
        ("https://evil.example", "cross-site"),
        ("null", "cross-site"),
        ("null", "same-site"),
    ] {
        let r = submit_with_origin(&env, &c, Some(o), sfs);
        assert_eq!(r.status, 403, "{o} {sfs}");
    }
    assert_eq!(
        submit_with_origin(&env, &c, None, "same-origin").status,
        403
    );
    // unknown profile, missing profile
    assert_eq!(
        submit(&env, &c, "approve", Some("admin@1"), &[]).status,
        400
    );
    assert_eq!(
        submit(&env, &c, "approve", Some("work@2"), &[]).status,
        400,
        "stale version"
    );
    assert_eq!(submit(&env, &c, "approve", None, &[]).status, 400);
    assert_eq!(submit(&env, &c, "maybe", Some("work@3"), &[]).status, 400);
    // none of that consumed the request: a correct submit still works
    assert_eq!(submit(&env, &c, "approve", Some("work@3"), &[]).status, 302);
}

fn submit_with_origin(env: &Env, c: &Consent, origin: Option<&str>, sfs: &str) -> Response {
    let body = format!(
        "request_id={}&csrf={}&decision=approve&profile=work%403",
        c.id,
        enc(&c.csrf)
    );
    let mut h = vec![
        ("cf-access-jwt-assertion", "owner"),
        ("content-type", "application/x-www-form-urlencoded"),
        ("cookie", c.cookie.as_str()),
        ("sec-fetch-site", sfs),
    ];
    if let Some(o) = origin {
        h.push(("origin", o));
    }
    call(env, Method::Post, "/authorize/consent", "", &h, &body)
}

#[test]
fn origin_null_with_same_origin_is_accepted_as_iphone_safari_sends_it() {
    let env = Env::new();
    let c = open_consent(&env);
    assert_eq!(
        submit_with_origin(&env, &c, Some("null"), "same-origin").status,
        302
    );
}

#[test]
fn double_submit_shows_a_clean_page() {
    let env = Env::new();
    let c = open_consent(&env);
    assert_eq!(submit(&env, &c, "approve", Some("work@3"), &[]).status, 302);
    let again = submit(&env, &c, "approve", Some("work@3"), &[]);
    assert_eq!(again.status, 200);
    assert!(text(&again).contains("Already handled"));
    assert!(again.header("location").is_none());
}

#[test]
fn deny_redirects_with_access_denied_and_iss() {
    let env = Env::new();
    let c = open_consent(&env);
    let r = submit(&env, &c, "deny", None, &[]);
    assert_eq!(r.status, 302);
    let loc = r.header("location").unwrap();
    assert!(loc.starts_with(REDIRECT));
    assert!(
        loc.contains("error=access_denied") && loc.contains("state=st1") && loc.contains("iss=")
    );
    assert!(!loc.contains("code="));
}

#[test]
fn consent_expires_after_ten_minutes() {
    let env = Env::new();
    let c = open_consent(&env);
    env.clock.advance_secs(601);
    let r = submit(&env, &c, "approve", Some("work@3"), &[]);
    assert_eq!(r.status, 410);
}

#[test]
fn unknown_client_hosts_never_cause_a_fetch_or_a_redirect() {
    let env = Env::new();
    for cid in [
        "https://evil.example/oauth/client",
        "https://claude.ai.evil.example/x",
        "http://claude.ai/x",
        "https://127.0.0.1/x",
        "https://gw.example.org/x",
        "dcr-AAAAAAAAAAAAAAAAAAAAAA",
        "not a url",
    ] {
        let q = authorize_query("").replace(&enc(CLIENT), &enc(cid));
        let r = call(
            &env,
            Method::Get,
            "/authorize",
            &q,
            &[("cf-access-jwt-assertion", "owner")],
            "",
        );
        assert_eq!(r.status, 403, "{cid}");
        assert!(r.header("location").is_none());
    }
    assert_eq!(env.fetches.get(), 0);
}

#[test]
fn authorize_error_routing() {
    let env = Env::new();
    let h = [("cf-access-jwt-assertion", "owner")];
    // Unregistered redirect: page, never a redirect.
    let q = authorize_query("").replace(&enc(REDIRECT), &enc("https://evil.example/cb"));
    let r = call(&env, Method::Get, "/authorize", &q, &h, "");
    assert_eq!(r.status, 400);
    assert!(r.header("location").is_none());
    // Bad PKCE method: redirect with error and iss.
    let q = authorize_query("").replace("S256", "plain");
    let r = call(&env, Method::Get, "/authorize", &q, &h, "");
    assert_eq!(r.status, 302);
    let loc = r.header("location").unwrap();
    assert!(
        loc.contains("error=invalid_request") && loc.contains("iss=") && loc.contains("state=st1")
    );
    // A repeated parameter (RFC 6749 §3.1) is an error; no ambiguous state is echoed.
    let r = call(
        &env,
        Method::Get,
        "/authorize",
        &authorize_query("&state=other"),
        &h,
        "",
    );
    assert_eq!(r.status, 302);
    let loc = r.header("location").unwrap();
    assert!(
        loc.contains("error=invalid_request") && !loc.contains("state="),
        "{loc}"
    );
    // Wrong resource.
    let q = authorize_query("").replace(
        &enc(&format!("{ORIGIN}/mcp")),
        &enc("https://other.example/mcp"),
    );
    let r = call(&env, Method::Get, "/authorize", &q, &h, "");
    assert!(
        r.header("location")
            .unwrap()
            .contains("error=invalid_target")
    );
    // Missing client id
    let r = call(
        &env,
        Method::Get,
        "/authorize",
        "response_type=code",
        &h,
        "",
    );
    assert_eq!(r.status, 400);
}

#[test]
fn hostile_client_name_is_escaped_and_the_page_is_locked_down() {
    let env = Env::new();
    let doc = serde_json::json!({"client_id": CLIENT, "client_name": "<img src=x onerror=alert(1)>\u{202E}Claude",
        "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none"});
    *env.cimd.borrow_mut() = Some(doc.to_string().into_bytes());
    let r = call(
        &env,
        Method::Get,
        "/authorize",
        &authorize_query(""),
        &[("cf-access-jwt-assertion", "owner")],
        "",
    );
    assert_eq!(r.status, 200);
    let html = text(&r);
    assert!(!html.contains("<img src=x"), "{html}");
    assert!(html.contains("&lt;img src=x"));
    assert!(!html.contains('\u{202E}'));
    let csp = r.header("content-security-policy").unwrap();
    assert!(csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"));
    assert_eq!(r.header("x-frame-options"), Some("DENY"));
    assert_eq!(r.header("cache-control"), Some("no-store"));
}

#[test]
fn bad_documents_refuse_consent() {
    let env = Env::new();
    let h = [("cf-access-jwt-assertion", "owner")];
    for body in [
        serde_json::json!({"client_id": "https://other.example/x", "redirect_uris": [REDIRECT]}),
        serde_json::json!({"client_id": CLIENT, "redirect_uris": [REDIRECT], "client_secret": "s"}),
        serde_json::json!({"client_id": CLIENT, "redirect_uris": ["http://evil.example/cb"]}),
    ] {
        *env.cimd.borrow_mut() = Some(body.to_string().into_bytes());
        assert_eq!(
            call(
                &env,
                Method::Get,
                "/authorize",
                &authorize_query(""),
                &h,
                ""
            )
            .status,
            403
        );
    }
    *env.cimd.borrow_mut() = None;
    assert_eq!(
        call(
            &env,
            Method::Get,
            "/authorize",
            &authorize_query(""),
            &h,
            ""
        )
        .status,
        503,
        "fetch failure is retryable"
    );
}

#[test]
fn code_cannot_be_redeemed_twice_and_reuse_kills_the_grant() {
    let env = Env::new();
    let c = open_consent(&env);
    let code = code_from(&submit(&env, &c, "approve", Some("work@3"), &[]));
    let t = exchange(&env, &code);
    let rt = json(&t)["refresh_token"].as_str().unwrap().to_owned();
    assert_eq!(json(&exchange(&env, &code))["error"], "invalid_grant");
    assert_eq!(json(&refresh(&env, &rt))["error"], "invalid_grant");
}

#[test]
fn media_types_are_matched_exactly() {
    let env = Env::new();
    let body = r#"{"redirect_uris":["http://127.0.0.1:7777/cb"],"client_name":"Local"}"#;
    for (ct, want) in [
        ("application/json", 201),
        ("application/json; charset=utf-8", 201),
        ("Application/JSON", 201),
        ("application/jsonp", 400),
        ("application/json-seq", 400),
        ("text/plain", 400),
    ] {
        let r = call(
            &env,
            Method::Post,
            "/register",
            "",
            &[("content-type", ct)],
            body,
        );
        assert_eq!(r.status, want, "{ct}");
    }
    let r = call(
        &env,
        Method::Post,
        "/token",
        "",
        &[("content-type", "application/x-www-form-urlencodedxyz")],
        "grant_type=refresh_token",
    );
    assert_eq!(r.status, 400);
}

#[test]
fn dcr_clients_register_but_cannot_consent_until_approved() {
    let env = Env::new();
    let r = call(
        &env,
        Method::Post,
        "/register",
        "",
        &[("content-type", "application/json")],
        r#"{"redirect_uris":["http://127.0.0.1:7777/cb"],"client_name":"Local","token_endpoint_auth_method":"client_secret_basic"}"#,
    );
    assert_eq!(r.status, 201);
    let d = json(&r);
    assert_eq!(d["token_endpoint_auth_method"], "none");
    assert!(d.get("client_secret").is_none());
    let id = d["client_id"].as_str().unwrap().to_owned();
    assert!(id.starts_with("dcr-"));
    let q = authorize_query("")
        .replace(&enc(CLIENT), &enc(&id))
        .replace(&enc(REDIRECT), &enc("http://127.0.0.1:7777/cb"));
    let h = [("cf-access-jwt-assertion", "owner")];
    assert_eq!(
        call(&env, Method::Get, "/authorize", &q, &h, "").status,
        403
    );
    // Admin approval (done through the store here; M5 adds the screen).
    let key = yugate_core::client::dcr_key(&id);
    let row = run(yugate_core::store::CasStore::get(&env.kv, &key))
        .unwrap()
        .unwrap();
    let mut rec: yugate_core::client::DcrClient = serde_json::from_slice(&row.value).unwrap();
    rec.approved = true;
    run(yugate_core::store::CasStore::compare_and_swap(
        &env.kv,
        &key,
        Some(row.version),
        serde_json::to_vec(&rec).unwrap(),
    ))
    .unwrap();
    // A different port on the loopback literal still matches.
    let q2 = q.replace("%3A7777", "%3A9999");
    assert_eq!(
        call(&env, Method::Get, "/authorize", &q2, &h, "").status,
        200
    );
    // Bad registrations
    let bad = |b: &str, ct: &str| {
        call(
            &env,
            Method::Post,
            "/register",
            "",
            &[("content-type", ct)],
            b,
        )
    };
    assert_eq!(
        json(&bad(
            r#"{"redirect_uris":["http://evil.example/cb"]}"#,
            "application/json"
        ))["error"],
        "invalid_redirect_uri"
    );
    assert_eq!(
        json(&bad("{}", "application/json"))["error"],
        "invalid_client_metadata"
    );
    assert_eq!(bad("{}", "text/plain").status, 400);
}

#[test]
fn registration_is_rate_limited() {
    let env = Env::new();
    let reg = || {
        call(
            &env,
            Method::Post,
            "/register",
            "",
            &[("content-type", "application/json")],
            r#"{"redirect_uris":["https://a.example/cb"]}"#,
        )
        .status
    };
    for _ in 0..10 {
        assert_eq!(reg(), 201);
    }
    assert_eq!(reg(), 429, "10 an hour from one address");
    env.clock.advance_secs(3601);
    assert_eq!(reg(), 201);
}

#[test]
fn registration_has_a_global_ceiling_for_distributed_floods() {
    let env = Env::new();
    let mut created = 0;
    for i in 0..300u32 {
        let ip = format!("2001:db8:{i:x}::1");
        let hs = [
            ("content-type", "application/json"),
            ("cf-connecting-ip", ip.as_str()),
        ];
        let r = call(
            &env,
            Method::Post,
            "/register",
            "",
            &hs,
            r#"{"redirect_uris":["https://a.example/cb"]}"#,
        );
        if r.status == 201 {
            created += 1;
        }
    }
    assert_eq!(created, 200);
}

#[test]
fn an_ipv6_prefix_shares_one_bucket() {
    let env = Env::new();
    let mut statuses = vec![];
    for i in 0..14u32 {
        // Same /64, different interface identifiers.
        let ip = format!("2001:db8:1:2:{i:x}::{i:x}");
        let hs = [
            ("content-type", "application/json"),
            ("cf-connecting-ip", ip.as_str()),
        ];
        let r = call(
            &env,
            Method::Post,
            "/register",
            "",
            &hs,
            r#"{"redirect_uris":["https://a.example/cb"]}"#,
        );
        statuses.push(r.status);
    }
    assert_eq!(statuses.iter().filter(|s| **s == 201).count(), 10);
    assert!(statuses[10..].iter().all(|s| *s == 429), "{statuses:?}");
}

#[test]
fn floods_are_limited_per_address_and_do_not_starve_other_callers() {
    let env = Env::new();
    let form = [("content-type", "application/x-www-form-urlencoded")];
    let from = |ip: &'static str, path: &str| {
        let hs = [form[0], ("cf-connecting-ip", ip)];
        call(
            &env,
            Method::Post,
            path,
            "",
            &hs,
            "grant_type=refresh_token&refresh_token=x&token=x",
        )
    };
    for path in ["/token", "/revoke"] {
        let limit = if path == "/token" { 120 } else { 60 };
        for _ in 0..limit {
            assert_ne!(from("198.51.100.7", path).status, 429, "{path}");
        }
        let over = from("198.51.100.7", path);
        assert_eq!(over.status, 429, "{path}");
        assert_eq!(over.header("retry-after"), Some("60"));
        // Another address, and the same address after the window, are served.
        assert_ne!(from("203.0.113.9", path).status, 429, "{path}");
    }
    env.clock.advance_secs(61);
    assert_ne!(from("198.51.100.7", "/token").status, 429);
    // A forged or oversized header value falls into the shared bucket instead of minting new ones.
    for i in 0..130 {
        let ip = format!("not an ip {i}");
        let hs = [form[0], ("cf-connecting-ip", ip.as_str())];
        let r = call(&env, Method::Post, "/token", "", &hs, "grant_type=x");
        if i < 120 {
            assert_ne!(r.status, 429, "{i}");
        } else {
            assert_eq!(r.status, 429, "{i}");
        }
    }
}

#[test]
fn a_grant_on_a_deactivated_profile_version_cannot_refresh() {
    let env = Env::new();
    let t = login(&env);
    let rt = t["refresh_token"].as_str().unwrap().to_owned();
    env.grants.deactivate("work", 3);
    let r = refresh(&env, &rt);
    assert_eq!(r.status, 400);
    assert_eq!(json(&r)["error"], "invalid_grant");
    // The family is revoked, not merely refused once.
    env.grants.deactivate("nothing", 1);
    assert_eq!(json(&refresh(&env, &rt))["error"], "invalid_grant");
    // And a new code for the dead version is not exchanged either.
    let c = open_consent(&env);
    let r = submit(&env, &c, "approve", Some("work@3"), &[]);
    let code = code_from(&r);
    assert_eq!(json(&exchange(&env, &code))["error"], "invalid_grant");
}

#[test]
fn token_key_rotation_drill() {
    use yugate_core::{grant_ops, grant_token::Kind};
    let mut env = Env::new(); // keys: k1 only
    let t = login(&env);
    let (old_access, old_refresh) = (
        t["access_token"].as_str().unwrap().to_owned(),
        t["refresh_token"].as_str().unwrap().to_owned(),
    );
    let k = |active: &str, ids: &[(&str, u8)]| {
        TokenKeys::new(
            active,
            ids.iter()
                .map(|(i, b)| ((*i).into(), vec![*b; 32]))
                .collect(),
        )
        .unwrap()
    };
    // 1. Add k2 and make it active, keeping k1 for verification.
    env.cfg.keys = k("k2", &[("k1", 9), ("k2", 10)]);
    let r = refresh(&env, &old_refresh);
    assert_eq!(
        r.status, 200,
        "an old-key refresh token still works during the rollout"
    );
    let new = json(&r);
    // 2. The new tokens are signed with k2 alone; the old ones need k1.
    let only_k2 = k("k2", &[("k2", 10)]);
    assert!(
        grant_ops::verify(
            &only_k2,
            new["access_token"].as_str().unwrap(),
            Kind::Access
        )
        .is_some()
    );
    assert!(grant_ops::verify(&only_k2, &old_access, Kind::Access).is_none());
    // 3. Dropping k1 now signs out exactly what has not refreshed since: the new refresh token lives.
    env.cfg.keys = only_k2;
    assert_eq!(
        refresh(&env, new["refresh_token"].as_str().unwrap()).status,
        200
    );
    let r = refresh(&env, &old_refresh);
    assert_eq!(
        (r.status, json(&r)["error"].as_str()),
        (400, Some("invalid_grant"))
    );
}

#[test]
fn consent_pages_are_limited_per_address() {
    let env = Env::new();
    let hs = [
        ("cf-access-jwt-assertion", "owner"),
        ("cf-connecting-ip", "198.51.100.7"),
    ];
    let q = authorize_query("");
    for _ in 0..60 {
        assert_ne!(
            call(&env, Method::Get, "/authorize", &q, &hs, "").status,
            429
        );
    }
    assert_eq!(
        call(&env, Method::Get, "/authorize", &q, &hs, "").status,
        429
    );
    let other = [
        ("cf-access-jwt-assertion", "owner"),
        ("cf-connecting-ip", "203.0.113.9"),
    ];
    assert_eq!(
        call(&env, Method::Get, "/authorize", &q, &other, "").status,
        200
    );
}

#[test]
fn revoke_ends_the_grant_and_never_reveals_anything() {
    let env = Env::new();
    let t = login(&env);
    let rt = t["refresh_token"].as_str().unwrap();
    let post = |b: String| {
        call(
            &env,
            Method::Post,
            "/revoke",
            "",
            &[("content-type", "application/x-www-form-urlencoded")],
            &b,
        )
    };
    // garbage, unknown and other-client requests are all a quiet 200
    assert_eq!(post("token=garbage".into()).status, 200);
    assert_eq!(
        post(format!(
            "token={rt}&client_id={}",
            enc("https://evil.example/c")
        ))
        .status,
        200
    );
    assert_eq!(
        json(&refresh(&env, rt))["token_type"],
        "Bearer",
        "other client's revoke did nothing"
    );
    let rt2 = json(&refresh(&env, rt))["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let _ = rt2;
    // revoking the access token kills the family
    let at = t["access_token"].as_str().unwrap();
    assert_eq!(post(format!("token={at}")).status, 200);
    assert_eq!(json(&refresh(&env, rt))["error"], "invalid_grant");
    assert_eq!(post("".into()).status, 400);
}

#[test]
fn token_endpoint_input_hygiene() {
    let env = Env::new();
    let r = call(
        &env,
        Method::Post,
        "/token",
        "",
        &[("content-type", "application/json")],
        "{}",
    );
    assert_eq!(
        (r.status, json(&r)["error"].as_str().unwrap()),
        (400, "invalid_request")
    );
    let r = token(
        &env,
        "grant_type=refresh_token&grant_type=refresh_token&refresh_token=x",
    );
    assert_eq!(json(&r)["error"], "invalid_request");
    let r = token(&env, "grant_type=password");
    assert_eq!(json(&r)["error"], "unsupported_grant_type");
    assert_eq!(r.header("pragma"), Some("no-cache"));
}

#[test]
fn routes_the_authorization_server_does_not_own_fall_through() {
    let env = Env::new();
    for (m, p) in [
        (Method::Post, "/mcp"),
        (Method::Get, "/nope"),
        (Method::Get, "/"),
    ] {
        let hs: Vec<(String, String)> = vec![];
        assert!(
            run(as_server::handle(
                &env,
                &Request {
                    method: m,
                    path: p,
                    query: "",
                    headers: &hs,
                    body: b""
                }
            ))
            .is_none()
        );
    }
}
