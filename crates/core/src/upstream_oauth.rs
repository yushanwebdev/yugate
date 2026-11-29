//! The gateway as an OAuth client of an upstream authorization server
//! (threats T10, T25; controls C25, C42; endpoint E13).
//!
//! Pure functions: build the authorization URL, validate the callback
//! (state, session, identity, `iss`), build the token and refresh requests, and
//! parse token responses. Fetching and storage belong to the adapter.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use subtle::ConstantTimeEq;
use url::Url;

use crate::{
    b64,
    clock::{Clock, UnixMillis},
    pkce,
    rng::Rng,
    upstream_pin::Pin,
};

pub const FLOW_TTL_SECS: u64 = 600;
const DEFAULT_EXPIRES_IN: u64 = 3600;
const MAX_EXPIRES_IN: u64 = 24 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    None,
    Basic,
    Post,
}

/// How the gateway is registered with the upstream.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientReg {
    pub client_id: String,
    pub secret: Option<String>,
    pub method: AuthMethod,
}

impl std::fmt::Debug for ClientReg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientReg")
            .field("client_id", &self.client_id)
            .field("secret", &self.secret.as_ref().map(|_| "[redacted]"))
            .field("method", &self.method)
            .finish()
    }
}

impl std::fmt::Debug for PendingFlow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingFlow")
            .field("connection_id", &self.connection_id)
            .field("state", &"[redacted]")
            .field("verifier", &"[redacted]")
            .field("identity", &self.identity)
            .field("started_at", &self.started_at)
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

/// A started, not yet completed authorization (one at a time, C42).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingFlow {
    pub connection_id: String,
    pub state: String,
    pub verifier: String,
    /// The admin identity (Access email) that started it.
    pub identity: String,
    /// The admin session (Access JWT `sid`/`iat` fingerprint) it was started in.
    pub session: String,
    pub started_at: UnixMillis,
    pub redirect_uri: String,
    pub issuer: String,
}

/// Who is starting a flow, for which connection, and where the callback lands.
#[derive(Debug, Clone, Copy)]
pub struct Start<'a> {
    pub connection_id: &'a str,
    pub redirect_uri: &'a str,
    pub identity: &'a str,
    pub session: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadEndpoint;

/// Begin an authorization. Returns the URL to send the owner's browser to.
pub fn begin(
    pin: &Pin,
    reg: &ClientReg,
    start: Start<'_>,
    rng: &impl Rng,
    clock: &impl Clock,
) -> Result<(String, PendingFlow), BadEndpoint> {
    let Start {
        connection_id,
        redirect_uri,
        identity,
        session,
    } = start;
    let verifier = b64::encode(&rng.bytes::<32>());
    let state = b64::encode(&rng.bytes::<24>());
    let mut url = Url::parse(&pin.authorization_endpoint).map_err(|_| BadEndpoint)?;
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("response_type", "code")
            .append_pair("client_id", &reg.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("state", &state)
            .append_pair("code_challenge", &pkce::challenge_for(&verifier))
            .append_pair("code_challenge_method", "S256")
            .append_pair("resource", &pin.resource);
        if !pin.scopes.is_empty() {
            q.append_pair("scope", &pin.scopes.join(" "));
        }
    }
    // Google issues a refresh token only with these.
    if url.host_str() == Some("accounts.google.com") {
        url.query_pairs_mut()
            .append_pair("access_type", "offline")
            .append_pair("prompt", "consent");
    }
    let flow = PendingFlow {
        connection_id: connection_id.to_owned(),
        state,
        verifier,
        identity: identity.to_owned(),
        session: session.to_owned(),
        started_at: clock.now(),
        redirect_uri: redirect_uri.to_owned(),
        issuer: pin.issuer.clone(),
    };
    Ok((url.to_string(), flow))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallbackError {
    /// The upstream answered with an `error` (the code only, never its text).
    Denied(String),
    Expired,
    /// A parameter appeared twice, or state is missing or wrong.
    BadState,
    /// Started by another admin session or identity (C42).
    WrongSession,
    /// The `iss` rules (RFC 9207, MCP authorization) failed (C25).
    BadIssuer,
    NoCode,
}

fn get<'a>(params: &'a [(String, String)], k: &str) -> Option<&'a str> {
    params.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
}

/// Validate the callback and return the authorization code.
pub fn check_callback(
    pin: &Pin,
    flow: &PendingFlow,
    params: &[(String, String)],
    identity: &str,
    session: &str,
    clock: &impl Clock,
) -> Result<String, CallbackError> {
    let mut seen = std::collections::HashSet::new();
    if !params.iter().all(|(k, _)| seen.insert(k.as_str())) {
        return Err(CallbackError::BadState);
    }
    if clock
        .now()
        .reached(flow.started_at.plus_secs(FLOW_TTL_SECS))
    {
        return Err(CallbackError::Expired);
    }
    let state = get(params, "state").unwrap_or("");
    if state.is_empty() || !bool::from(state.as_bytes().ct_eq(flow.state.as_bytes())) {
        return Err(CallbackError::BadState);
    }
    let same = |a: &str, b: &str| bool::from(a.as_bytes().ct_eq(b.as_bytes()));
    if !same(&flow.identity, identity) || !same(&flow.session, session) {
        return Err(CallbackError::WrongSession);
    }
    // The four rows of the iss table: advertised and present must match; advertised and
    // absent is refused; not advertised and present must still match; neither is fine.
    match (pin.iss_supported, get(params, "iss")) {
        (_, Some(iss)) if iss.trim_end_matches('/') != flow.issuer.trim_end_matches('/') => {
            return Err(CallbackError::BadIssuer);
        }
        (true, None) => return Err(CallbackError::BadIssuer),
        _ => {}
    }
    if let Some(e) = get(params, "error") {
        let code: String = e
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
            .take(40)
            .collect();
        return Err(CallbackError::Denied(code));
    }
    get(params, "code")
        .filter(|c| !c.is_empty() && c.len() <= 4096)
        .map(str::to_owned)
        .ok_or(CallbackError::NoCode)
}

/// A form POST to the token endpoint.
#[derive(Clone, PartialEq, Eq)]
pub struct FormRequest {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl std::fmt::Debug for FormRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FormRequest")
            .field("url", &self.url)
            .field("headers", &"[redacted]")
            .field("body", &"[redacted]")
            .finish()
    }
}

fn form(fields: &[(&str, &str)]) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in fields {
        s.append_pair(k, v);
    }
    s.finish()
}

fn client_auth(
    reg: &ClientReg,
    fields: &mut Vec<(String, String)>,
    headers: &mut Vec<(String, String)>,
) {
    match (reg.method, &reg.secret) {
        (AuthMethod::Basic, Some(secret)) => {
            let enc =
                |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
            let raw = format!("{}:{}", enc(&reg.client_id), enc(secret));
            use base64::{Engine, engine::general_purpose::STANDARD};
            headers.push((
                "Authorization".into(),
                format!("Basic {}", STANDARD.encode(raw)),
            ));
        }
        (AuthMethod::Post, Some(secret)) => {
            fields.push(("client_id".into(), reg.client_id.clone()));
            fields.push(("client_secret".into(), secret.clone()));
        }
        _ => fields.push(("client_id".into(), reg.client_id.clone())),
    }
}

fn token_form(pin: &Pin, reg: &ClientReg, mut fields: Vec<(String, String)>) -> FormRequest {
    let mut headers = vec![
        (
            "Content-Type".to_owned(),
            "application/x-www-form-urlencoded".to_owned(),
        ),
        ("Accept".to_owned(), "application/json".to_owned()),
    ];
    client_auth(reg, &mut fields, &mut headers);
    let pairs: Vec<(&str, &str)> = fields
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    FormRequest {
        url: pin.token_endpoint.clone(),
        headers,
        body: form(&pairs),
    }
}

#[must_use]
pub fn exchange_request(pin: &Pin, reg: &ClientReg, code: &str, flow: &PendingFlow) -> FormRequest {
    token_form(
        pin,
        reg,
        vec![
            ("grant_type".into(), "authorization_code".into()),
            ("code".into(), code.into()),
            ("redirect_uri".into(), flow.redirect_uri.clone()),
            ("code_verifier".into(), flow.verifier.clone()),
            ("resource".into(), pin.resource.clone()),
        ],
    )
}

#[must_use]
pub fn refresh_request(pin: &Pin, reg: &ClientReg, refresh_token: &str) -> FormRequest {
    token_form(
        pin,
        reg,
        vec![
            ("grant_type".into(), "refresh_token".into()),
            ("refresh_token".into(), refresh_token.into()),
            ("resource".into(), pin.resource.clone()),
        ],
    )
}

/// Upstream credentials as stored (sealed by the adapter before they are written).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenSet {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: UnixMillis,
    pub scope: Option<String>,
}

impl std::fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenSet")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    /// `invalid_grant`: the refresh token is dead; the connection needs re-authorization.
    InvalidGrant,
    /// `invalid_client`: the upstream no longer accepts our registration or secret.
    /// Authorizing again only helps with a fresh registration.
    InvalidClient,
    /// Any other OAuth error, or a response that is not a token response.
    Rejected,
    Malformed,
}

impl TokenSet {
    /// Whether the access token is within `skew_secs` of expiring.
    #[must_use]
    pub fn expires_within(&self, now: UnixMillis, skew_secs: u64) -> bool {
        now.plus_secs(skew_secs).reached(self.expires_at)
    }
}

/// Parse a token endpoint response. For a refresh, `previous_refresh` is kept
/// if the response carries no new refresh token.
pub fn parse_token_response(
    body: &[u8],
    now: UnixMillis,
    previous_refresh: Option<&str>,
) -> Result<TokenSet, TokenError> {
    let v: Value = serde_json::from_slice(body).map_err(|_| TokenError::Malformed)?;
    if let Some(e) = v.get("error").and_then(Value::as_str) {
        return Err(match e {
            "invalid_grant" => TokenError::InvalidGrant,
            // Retrying never helps, so it surfaces as needing the owner.
            "invalid_client" => TokenError::InvalidClient,
            _ => TokenError::Rejected,
        });
    }
    let access = v
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|a| !a.is_empty())
        .ok_or(TokenError::Malformed)?;
    // `token_type` is case-insensitive (RFC 6750); Google omits nothing, but be strict about Bearer.
    if !v
        .get("token_type")
        .and_then(Value::as_str)
        .is_some_and(|t| t.eq_ignore_ascii_case("bearer"))
    {
        return Err(TokenError::Rejected);
    }
    let expires_in = v
        .get("expires_in")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_EXPIRES_IN)
        .clamp(1, MAX_EXPIRES_IN);
    Ok(TokenSet {
        access_token: access.to_owned(),
        refresh_token: v
            .get("refresh_token")
            .and_then(Value::as_str)
            .filter(|r| !r.is_empty())
            .or(previous_refresh)
            .map(str::to_owned),
        expires_at: now.plus_secs(expires_in),
        scope: v.get("scope").and_then(Value::as_str).map(str::to_owned),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{clock::ManualClock, rng::TestRng};
    use serde_json::json;

    fn pin(host: &str, iss: bool) -> Pin {
        Pin {
            resource: format!("https://{host}/mcp"),
            resource_origin: format!("https://{host}"),
            issuer: format!("https://{host}"),
            authorization_endpoint: format!("https://{host}/authorize"),
            token_endpoint: format!("https://{host}/token"),
            registration_endpoint: None,
            scopes: vec!["read".into(), "write".into()],
            iss_supported: iss,
            auth_methods: vec!["none".into()],
            cimd_supported: false,
        }
    }

    fn reg(method: AuthMethod, secret: Option<&str>) -> ClientReg {
        ClientReg {
            client_id: "cid".into(),
            secret: secret.map(Into::into),
            method,
        }
    }

    fn start(p: &Pin) -> (Url, PendingFlow, ManualClock) {
        let clock = ManualClock::at(1_000_000);
        let (u, f) = begin(
            p,
            &reg(AuthMethod::None, None),
            Start {
                connection_id: "conn1",
                redirect_uri: "https://admin.example.org/oauth/upstream/callback/conn1",
                identity: "owner@example.org",
                session: "sess",
            },
            &TestRng::seeded(1),
            &clock,
        )
        .unwrap();
        (Url::parse(&u).unwrap(), f, clock)
    }

    fn q(u: &Url, k: &str) -> Option<String> {
        u.query_pairs()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.into_owned())
    }

    fn cb(flow: &PendingFlow, extra: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut v = vec![
            ("state".to_owned(), flow.state.clone()),
            ("code".to_owned(), "abc".to_owned()),
        ];
        v.extend(
            extra
                .iter()
                .map(|(k, x)| ((*k).to_owned(), (*x).to_owned())),
        );
        v
    }

    #[test]
    fn authorization_url_carries_pkce_state_resource_and_scope() {
        let (u, f, _) = start(&pin("mcp.notion.com", true));
        assert_eq!(u.host_str(), Some("mcp.notion.com"));
        assert_eq!(q(&u, "response_type").as_deref(), Some("code"));
        assert_eq!(q(&u, "code_challenge_method").as_deref(), Some("S256"));
        assert_eq!(
            q(&u, "code_challenge"),
            Some(pkce::challenge_for(&f.verifier))
        );
        assert_eq!(
            q(&u, "resource").as_deref(),
            Some("https://mcp.notion.com/mcp")
        );
        assert_eq!(q(&u, "scope").as_deref(), Some("read write"));
        assert_eq!(q(&u, "state").as_deref(), Some(f.state.as_str()));
        assert_eq!(q(&u, "access_type"), None);
        assert!(pkce::validate_verifier(&f.verifier).is_ok());
        let (g, _, _) = start(&pin("accounts.google.com", false));
        assert_eq!(
            (q(&g, "access_type").as_deref(), q(&g, "prompt").as_deref()),
            (Some("offline"), Some("consent"))
        );
    }

    #[test]
    fn the_callback_checks_state_session_identity_expiry_and_iss() {
        let p = pin("mcp.notion.com", true);
        let (_, f, clock) = start(&p);
        let ok = |params: &[(String, String)], who: &str, sess: &str| {
            check_callback(&p, &f, params, who, sess, &clock)
        };
        let iss = f.issuer.clone();
        assert_eq!(
            ok(&cb(&f, &[("iss", &iss)]), "owner@example.org", "sess"),
            Ok("abc".into())
        );
        assert_eq!(
            ok(
                &cb(&f, &[("iss", &format!("{iss}/"))]),
                "owner@example.org",
                "sess"
            ),
            Ok("abc".into())
        );
        // iss advertised but absent, or wrong.
        assert_eq!(
            ok(&cb(&f, &[]), "owner@example.org", "sess"),
            Err(CallbackError::BadIssuer)
        );
        assert_eq!(
            ok(
                &cb(&f, &[("iss", "https://accounts.google.com")]),
                "owner@example.org",
                "sess"
            ),
            Err(CallbackError::BadIssuer)
        );
        // State missing, wrong, repeated.
        assert_eq!(
            ok(
                &[("code".into(), "abc".into()), ("iss".into(), iss.clone())],
                "owner@example.org",
                "sess"
            ),
            Err(CallbackError::BadState)
        );
        let mut wrong = cb(&f, &[("iss", &iss)]);
        wrong[0].1 = "nope".into();
        assert_eq!(
            ok(&wrong, "owner@example.org", "sess"),
            Err(CallbackError::BadState)
        );
        let mut dup = cb(&f, &[("iss", &iss)]);
        dup.push(("code".into(), "other".into()));
        assert_eq!(
            ok(&dup, "owner@example.org", "sess"),
            Err(CallbackError::BadState)
        );
        // Another session or identity finishing the flow (login CSRF).
        assert_eq!(
            ok(
                &cb(&f, &[("iss", &iss)]),
                "owner@example.org",
                "other-session"
            ),
            Err(CallbackError::WrongSession)
        );
        assert_eq!(
            ok(&cb(&f, &[("iss", &iss)]), "intruder@example.org", "sess"),
            Err(CallbackError::WrongSession)
        );
        // An upstream error reports its code only.
        let mut e = cb(
            &f,
            &[
                ("iss", &iss),
                ("error", "access_denied<script>"),
                ("error_description", "x"),
            ],
        );
        e.retain(|(k, _)| k != "code");
        assert_eq!(
            ok(&e, "owner@example.org", "sess"),
            Err(CallbackError::Denied("access_deniedscript".into()))
        );
        assert_eq!(
            ok(
                &[
                    ("state".into(), f.state.clone()),
                    ("iss".into(), iss.clone())
                ],
                "owner@example.org",
                "sess"
            ),
            Err(CallbackError::NoCode)
        );
        clock.advance_secs(FLOW_TTL_SECS);
        assert_eq!(
            ok(&cb(&f, &[("iss", &iss)]), "owner@example.org", "sess"),
            Err(CallbackError::Expired)
        );
    }

    #[test]
    fn iss_rules_when_the_server_does_not_advertise_support() {
        let p = pin("mcp.notion.com", false);
        let (_, f, clock) = start(&p);
        let run = |extra: &[(&str, &str)]| {
            check_callback(&p, &f, &cb(&f, extra), "owner@example.org", "sess", &clock)
        };
        assert_eq!(run(&[]), Ok("abc".into()));
        assert_eq!(run(&[("iss", &f.issuer)]), Ok("abc".into()));
        assert_eq!(
            run(&[("iss", "https://evil.example")]),
            Err(CallbackError::BadIssuer),
            "a present iss must match even when not advertised"
        );
    }

    #[test]
    fn token_requests_carry_resource_pkce_and_client_authentication() {
        let p = pin("mcp.notion.com", true);
        let (_, f, _) = start(&p);
        let none = exchange_request(&p, &reg(AuthMethod::None, None), "the-code", &f);
        assert_eq!(none.url, "https://mcp.notion.com/token");
        assert!(
            none.body.contains("grant_type=authorization_code")
                && none.body.contains("code_verifier=")
                && none.body.contains("client_id=cid")
        );
        assert!(
            none.body
                .contains("resource=https%3A%2F%2Fmcp.notion.com%2Fmcp")
        );
        assert!(!none.headers.iter().any(|(k, _)| k == "Authorization"));
        let basic = refresh_request(&p, &reg(AuthMethod::Basic, Some("s e:cret")), "rt1");
        let auth = &basic
            .headers
            .iter()
            .find(|(k, _)| k == "Authorization")
            .unwrap()
            .1;
        use base64::{Engine, engine::general_purpose::STANDARD};
        assert_eq!(
            STANDARD
                .decode(auth.strip_prefix("Basic ").unwrap())
                .unwrap(),
            b"cid:s+e%3Acret"
        );
        assert!(
            basic.body.contains("grant_type=refresh_token")
                && basic.body.contains("refresh_token=rt1")
                && !basic.body.contains("client_secret")
                && !basic.body.contains("client_id")
        );
        let post = refresh_request(&p, &reg(AuthMethod::Post, Some("sec")), "rt1");
        assert!(post.body.contains("client_secret=sec") && post.body.contains("client_id=cid"));
        assert!(!post.headers.iter().any(|(k, _)| k == "Authorization"));
    }

    #[test]
    fn token_responses() {
        let now = UnixMillis(5_000);
        let t = parse_token_response(json!({"access_token":"a","token_type":"Bearer","expires_in":300,"refresh_token":"r","scope":"read"}).to_string().as_bytes(), now, None).unwrap();
        assert_eq!(
            (
                t.access_token.as_str(),
                t.refresh_token.as_deref(),
                t.expires_at,
                t.scope.as_deref()
            ),
            ("a", Some("r"), UnixMillis(305_000), Some("read"))
        );
        // A refresh without a new refresh token keeps the old one; expires_in is clamped and defaulted.
        let t = parse_token_response(
            json!({"access_token":"b","token_type":"bearer","expires_in":10_000_000})
                .to_string()
                .as_bytes(),
            now,
            Some("old"),
        )
        .unwrap();
        assert_eq!(
            (t.refresh_token.as_deref(), t.expires_at),
            (Some("old"), now.plus_secs(MAX_EXPIRES_IN))
        );
        let t = parse_token_response(
            json!({"access_token":"c","token_type":"Bearer"})
                .to_string()
                .as_bytes(),
            now,
            None,
        )
        .unwrap();
        assert_eq!(t.expires_at, now.plus_secs(DEFAULT_EXPIRES_IN));
        assert!(t.expires_within(now.plus_secs(DEFAULT_EXPIRES_IN - 30), 60));
        assert!(!t.expires_within(now, 60));
        let err = |v: Value| parse_token_response(v.to_string().as_bytes(), now, None).unwrap_err();
        assert_eq!(
            err(json!({"error":"invalid_grant","error_description":"x"})),
            TokenError::InvalidGrant
        );
        assert_eq!(
            err(json!({"error":"invalid_client"})),
            TokenError::InvalidClient
        );
        assert_eq!(err(json!({"error":"server_error"})), TokenError::Rejected);
        assert_eq!(
            err(json!({"access_token":"a","token_type":"MAC"})),
            TokenError::Rejected
        );
        assert_eq!(
            err(json!({"access_token":"","token_type":"Bearer"})),
            TokenError::Malformed
        );
        assert_eq!(err(json!("nope")), TokenError::Malformed);
        assert_eq!(
            parse_token_response(b"<html>", now, None).unwrap_err(),
            TokenError::Malformed
        );
        // Credentials never print.
        let dbg = format!(
            "{:?}",
            parse_token_response(
                json!({"access_token":"SECRETVALUE","token_type":"Bearer","refresh_token":"R2"})
                    .to_string()
                    .as_bytes(),
                now,
                None
            )
            .unwrap()
        );
        assert!(!dbg.contains("SECRETVALUE") && !dbg.contains("R2"));
    }

    #[test]
    fn debug_output_never_carries_secrets() {
        let reg = ClientReg {
            client_id: "cid".into(),
            secret: Some("SUPERSECRET".into()),
            method: AuthMethod::Basic,
        };
        let flow = PendingFlow {
            connection_id: "c-1".into(),
            state: "STATEVALUE".into(),
            verifier: "VERIFIERVALUE".into(),
            identity: "me".into(),
            session: "SESSIONFP".into(),
            started_at: UnixMillis(1),
            redirect_uri: "https://a/b".into(),
            issuer: "https://i".into(),
        };
        let form = FormRequest {
            url: "https://t/token".into(),
            headers: vec![("Authorization".into(), "Basic SECRETB64".into())],
            body: "grant_type=refresh_token&refresh_token=REFRESHTOKEN".into(),
        };
        let out = format!("{reg:?} {flow:?} {form:?}");
        for s in [
            "SUPERSECRET",
            "STATEVALUE",
            "VERIFIERVALUE",
            "SESSIONFP",
            "SECRETB64",
            "REFRESHTOKEN",
        ] {
            assert!(!out.contains(s), "{s} leaked: {out}");
        }
    }
}
