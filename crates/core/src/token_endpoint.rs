//! `POST /token` (endpoints E6 and E7). The adapter hands over the raw form
//! body; this returns the status and JSON body to send. Public clients only
//! (decision D7): no secret is ever read.

use serde_json::json;

use crate::{
    clock::Clock,
    code::{self, CodeError, Redemption},
    family::{Family, RevokeReason},
    grant_ops::{self, GrantStores, OpError, RefreshResult},
    grant_token::{FamilyId, Kind, TokenKeys},
    redirect::{self, ResourceError},
    rng::Rng,
    scope,
    store::CasStore,
};

pub const MAX_BODY_BYTES: usize = 8 * 1024;

/// A parsed `application/x-www-form-urlencoded` body. Repeating any parameter
/// other than `resource` is an error (RFC 6749 §3.2).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Form {
    pairs: Vec<(String, String)>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FormError {
    TooLarge,
    Duplicate,
}

impl Form {
    pub fn parse(body: &[u8]) -> Result<Self, FormError> {
        if body.len() > MAX_BODY_BYTES {
            return Err(FormError::TooLarge);
        }
        let pairs: Vec<(String, String)> = url::form_urlencoded::parse(body)
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        for (i, (k, _)) in pairs.iter().enumerate() {
            if k != "resource" && pairs[..i].iter().any(|(p, _)| p == k) {
                return Err(FormError::Duplicate);
            }
        }
        Ok(Self { pairs })
    }

    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
            .filter(|v| !v.is_empty())
    }

    #[must_use]
    pub fn all(&self, name: &str) -> Vec<&str> {
        self.pairs
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

/// Status and JSON body of a `/token` answer. The adapter adds
/// `Cache-Control: no-store` and `Pragma: no-cache`.
#[derive(Debug, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub body: String,
}

fn error(status: u16, code: &str) -> Reply {
    let description = match code {
        "invalid_request" => "The request is malformed.",
        "invalid_grant" => "The grant is invalid, expired or already used.",
        "invalid_target" => "The resource is not this server's MCP endpoint.",
        "invalid_scope" => "The scope is not allowed.",
        "unsupported_grant_type" => "Only authorization_code and refresh_token are supported.",
        "server_error" => "Temporarily unavailable.",
        _ => "",
    };
    Reply {
        status,
        body: json!({"error": code, "error_description": description}).to_string(),
    }
}

fn success(pair: crate::family::TokenPair) -> Reply {
    Reply {
        status: 200,
        body: json!({
            "access_token": pair.access_token.into_response_value(),
            "token_type": "Bearer",
            "expires_in": pair.expires_in,
            "refresh_token": pair.refresh_token.into_response_value(),
            "scope": scope::MCP,
        })
        .to_string(),
    }
}

pub struct Ctx<'a, C: CasStore, G: GrantStores, K: Clock, R: Rng> {
    /// Authorization codes (D1 in production).
    pub codes: &'a C,
    pub grants: &'a G,
    pub keys: &'a TokenKeys,
    pub clock: &'a K,
    pub rng: &'a R,
    pub mcp_url: &'a str,
}

fn resource_error(e: &ResourceError) -> Reply {
    match e {
        ResourceError::Multiple | ResourceError::Unparseable => error(400, "invalid_request"),
        ResourceError::WrongResource => error(400, "invalid_target"),
    }
}

/// Answer a token request. Store failures become a retryable 503 with no detail.
pub async fn handle<C, G, K, R>(ctx: &Ctx<'_, C, G, K, R>, form: &Form) -> Reply
where
    C: CasStore,
    G: GrantStores,
    K: Clock,
    R: Rng,
{
    let out = match form.get("grant_type") {
        Some("authorization_code") => authorization_code(ctx, form).await,
        Some("refresh_token") => refresh(ctx, form).await,
        Some(_) => Ok(error(400, "unsupported_grant_type")),
        None => Ok(error(400, "invalid_request")),
    };
    out.unwrap_or_else(|()| error(503, "server_error"))
}

async fn authorization_code<C, G, K, R>(ctx: &Ctx<'_, C, G, K, R>, form: &Form) -> Result<Reply, ()>
where
    C: CasStore,
    G: GrantStores,
    K: Clock,
    R: Rng,
{
    let (Some(code_value), Some(client_id), Some(redirect_uri)) = (
        form.get("code"),
        form.get("client_id"),
        form.get("redirect_uri"),
    ) else {
        return Ok(error(400, "invalid_request"));
    };
    let token_resource = match redirect::check_resource(&form.all("resource"), ctx.mcp_url) {
        Ok(r) => r,
        Err(e) => return Ok(resource_error(&e)),
    };
    let family_id = FamilyId::generate(ctx.rng);
    let redeemed = code::redeem(
        ctx.codes,
        ctx.clock,
        Redemption {
            code: code_value,
            client_id,
            redirect_uri,
            code_verifier: form.get("code_verifier"),
        },
        &family_id,
    )
    .await;
    let rec = match redeemed {
        Ok(r) => r,
        Err(CodeError::Reused { family }) => {
            // C24: a replayed code kills what the first redemption made.
            if let Some(f) = family {
                grant_ops::revoke(
                    &ctx.grants.for_family(&f),
                    ctx.clock,
                    RevokeReason::CodeReuse,
                )
                .await
                .map_err(|_: OpError<_>| ())?;
            }
            return Ok(error(400, "invalid_grant"));
        }
        Err(CodeError::Store(_)) => return Err(()),
        Err(_) => return Ok(error(400, "invalid_grant")),
    };
    // RFC 8707 §2.2: a token-request resource must not widen the authorization's.
    if token_resource.is_some() && rec.resource.is_some() && token_resource != rec.resource {
        return Ok(error(400, "invalid_target"));
    }
    if !ctx
        .grants
        .profile_active(&rec.profile, rec.profile_version)
        .await?
    {
        return Ok(error(400, "invalid_grant"));
    }
    let now = ctx.clock.now();
    let mut fam = Family::create(
        family_id,
        &rec.client_id,
        &rec.profile,
        rec.profile_version,
        rec.resource.clone().or(token_resource),
        now,
    );
    fam.client_doc_hash = rec.client_doc_hash.clone();
    let store = ctx.grants.for_family(&fam.id);
    if !grant_ops::create(&store, &fam).await.map_err(|_| ())? {
        return Err(());
    }
    ctx.grants.created(&fam).await;
    Ok(success(crate::family::issue_pair(ctx.keys, &fam, now)))
}

async fn refresh<C, G, K, R>(ctx: &Ctx<'_, C, G, K, R>, form: &Form) -> Result<Reply, ()>
where
    C: CasStore,
    G: GrantStores,
    K: Clock,
    R: Rng,
{
    let Some(raw) = form.get("refresh_token") else {
        return Ok(error(400, "invalid_request"));
    };
    if let Err(e) = redirect::check_resource(&form.all("resource"), ctx.mcp_url) {
        return Ok(resource_error(&e));
    }
    // Scope can narrow but never widen; the only scope is `mcp`.
    if form
        .get("scope")
        .is_some_and(|s| s.split(' ').any(|p| !p.is_empty() && p != scope::MCP))
    {
        return Ok(error(400, "invalid_scope"));
    }
    let Some(claims) = grant_ops::verify(ctx.keys, raw, Kind::Refresh) else {
        return Ok(error(400, "invalid_grant"));
    };
    let store = ctx.grants.for_family(&claims.family);
    // A refresh from a client other than the one the grant belongs to is a
    // stolen-token signal, but not proof; refuse without touching state.
    let family = grant_ops::get(&store).await.map_err(|_| ())?;
    if let Some(cid) = form.get("client_id")
        && family.as_ref().is_none_or(|f| f.client_id != cid)
    {
        return Ok(error(400, "invalid_grant"));
    }
    // A grant whose profile version was deleted or deactivated ends here, so the
    // client is sent back to consent instead of refreshing tokens `/mcp` refuses (C36).
    if let Some(f) = family
        && !ctx
            .grants
            .profile_active(&f.profile, f.profile_version)
            .await?
    {
        grant_ops::revoke(&store, ctx.clock, RevokeReason::ProfileDeleted)
            .await
            .map_err(|_| ())?;
        return Ok(error(400, "invalid_grant"));
    }
    match grant_ops::refresh(&store, ctx.keys, ctx.clock, &claims)
        .await
        .map_err(|_| ())?
    {
        RefreshResult::Issued(_, pair) => Ok(success(pair)),
        RefreshResult::Rejected(_) | RefreshResult::Revoked(_) => Ok(error(400, "invalid_grant")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        clock::ManualClock,
        code::CodeRecord,
        grant_ops::MemGrants,
        rng::TestRng,
        store::{MemStore, block_on_ready as run},
    };

    const MCP: &str = "https://gw.example.org/mcp";
    const CLIENT: &str = "https://claude.ai/oauth/mcp-oauth-client-metadata";
    const REDIRECT: &str = "https://claude.ai/api/mcp/auth_callback";
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    struct Fx {
        codes: MemStore,
        grants: MemGrants,
        keys: TokenKeys,
        clock: ManualClock,
        rng: TestRng,
    }

    impl Fx {
        fn new() -> Self {
            Self {
                codes: MemStore::default(),
                grants: MemGrants::default(),
                keys: TokenKeys::new("k1", vec![("k1".into(), vec![3u8; 32])]).unwrap(),
                clock: ManualClock::at(5_000_000),
                rng: TestRng::seeded(11),
            }
        }
        fn ctx(&self) -> Ctx<'_, MemStore, MemGrants, ManualClock, TestRng> {
            Ctx {
                codes: &self.codes,
                grants: &self.grants,
                keys: &self.keys,
                clock: &self.clock,
                rng: &self.rng,
                mcp_url: MCP,
            }
        }
        fn code(&self) -> String {
            run(code::issue(
                &self.codes,
                &self.rng,
                CodeRecord {
                    client_id: CLIENT.into(),
                    redirect_uri: REDIRECT.into(),
                    profile: "work".into(),
                    profile_version: 1,
                    challenge: CHALLENGE.into(),
                    resource: Some(MCP.into()),
                    issued_at: self.clock.now(),
                    redeemed_family: None,
                    used: false,
                    client_doc_hash: Some("h".into()),
                },
            ))
            .unwrap()
        }
        fn post(&self, body: &str) -> (u16, serde_json::Value) {
            let f = Form::parse(body.as_bytes()).unwrap();
            let r = run(handle(&self.ctx(), &f));
            (r.status, serde_json::from_str(&r.body).unwrap())
        }
        fn exchange(&self, code: &str) -> (u16, serde_json::Value) {
            self.post(&format!("grant_type=authorization_code&code={code}&client_id={}&redirect_uri={}&code_verifier={VERIFIER}&resource={}",
                enc(CLIENT), enc(REDIRECT), enc(MCP)))
        }
        fn refresh(&self, rt: &str) -> (u16, serde_json::Value) {
            self.post(&format!(
                "grant_type=refresh_token&refresh_token={rt}&client_id={}&resource={}",
                enc(CLIENT),
                enc(MCP)
            ))
        }
    }

    fn enc(s: &str) -> String {
        url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
    }

    fn err(v: &serde_json::Value) -> &str {
        v["error"].as_str().unwrap()
    }

    #[test]
    fn code_flow_issues_tokens() {
        let fx = Fx::new();
        let (st, v) = fx.exchange(&fx.code());
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["token_type"], "Bearer");
        assert_eq!(v["expires_in"], 3600);
        assert_eq!(v["scope"], "mcp");
        let at = v["access_token"].as_str().unwrap();
        let rt = v["refresh_token"].as_str().unwrap();
        assert!(at.starts_with("a.") && rt.starts_with("r."));
        let ac = grant_ops::verify(&fx.keys, at, Kind::Access).unwrap();
        let f = run(grant_ops::get(&fx.grants.for_family(&ac.family)))
            .unwrap()
            .unwrap();
        assert_eq!(
            (f.client_id.as_str(), f.profile.as_str(), f.profile_version),
            (CLIENT, "work", 1)
        );
    }

    #[test]
    fn code_reuse_revokes_the_grant() {
        let fx = Fx::new();
        let code = fx.code();
        let (_, v) = fx.exchange(&code);
        let at =
            grant_ops::verify(&fx.keys, v["access_token"].as_str().unwrap(), Kind::Access).unwrap();
        let (st, e) = fx.exchange(&code);
        assert_eq!((st, err(&e)), (400, "invalid_grant"));
        let f = run(grant_ops::get(&fx.grants.for_family(&at.family)))
            .unwrap()
            .unwrap();
        assert!(f.is_revoked());
        assert!(
            run(grant_ops::authenticate(
                &fx.grants.for_family(&at.family),
                &fx.clock,
                &at
            ))
            .unwrap()
            .is_err()
        );
        // The refresh token from the first redemption is dead too.
        let (st, e) = fx.refresh(v["refresh_token"].as_str().unwrap());
        assert_eq!((st, err(&e)), (400, "invalid_grant"));
    }

    #[test]
    fn code_flow_rejections() {
        let fx = Fx::new();
        let bad = |body: String| fx.post(&body);
        // wrong verifier burns the code
        let c = fx.code();
        let (st, e) = bad(format!(
            "grant_type=authorization_code&code={c}&client_id={}&redirect_uri={}&code_verifier={}",
            enc(CLIENT),
            enc(REDIRECT),
            "a".repeat(43)
        ));
        assert_eq!((st, err(&e)), (400, "invalid_grant"));
        assert_eq!(err(&fx.exchange(&c).1), "invalid_grant");
        // missing verifier
        let c = fx.code();
        let (_, e) = bad(format!(
            "grant_type=authorization_code&code={c}&client_id={}&redirect_uri={}",
            enc(CLIENT),
            enc(REDIRECT)
        ));
        assert_eq!(err(&e), "invalid_grant");
        // wrong redirect
        let c = fx.code();
        let (_, e) = bad(format!(
            "grant_type=authorization_code&code={c}&client_id={}&redirect_uri={}&code_verifier={VERIFIER}",
            enc(CLIENT),
            enc("https://claude.ai/other")
        ));
        assert_eq!(err(&e), "invalid_grant");
        // wrong client
        let c = fx.code();
        let (_, e) = bad(format!(
            "grant_type=authorization_code&code={c}&client_id={}&redirect_uri={}&code_verifier={VERIFIER}",
            enc("https://other.example/c"),
            enc(REDIRECT)
        ));
        assert_eq!(err(&e), "invalid_grant");
        // wrong resource: not burned before the check, so a fresh code
        let c = fx.code();
        let (_, e) = bad(format!(
            "grant_type=authorization_code&code={c}&client_id={}&redirect_uri={}&code_verifier={VERIFIER}&resource={}",
            enc(CLIENT),
            enc(REDIRECT),
            enc("https://other.example/mcp")
        ));
        assert_eq!(err(&e), "invalid_target");
        // expired
        let c = fx.code();
        fx.clock.advance_secs(61);
        assert_eq!(err(&fx.exchange(&c).1), "invalid_grant");
        // missing params and bad grant types
        assert_eq!(
            err(&bad("grant_type=authorization_code".into()).1),
            "invalid_request"
        );
        assert_eq!(err(&bad("".into()).1), "invalid_request");
        assert_eq!(
            err(&bad("grant_type=password&username=a".into()).1),
            "unsupported_grant_type"
        );
        assert_eq!(
            err(&bad("grant_type=client_credentials".into()).1),
            "unsupported_grant_type"
        );
    }

    #[test]
    fn refresh_rotates_and_replays() {
        let fx = Fx::new();
        let (_, v) = fx.exchange(&fx.code());
        let rt1 = v["refresh_token"].as_str().unwrap().to_owned();
        let (st, v2) = fx.refresh(&rt1);
        assert_eq!(st, 200);
        let rt2 = v2["refresh_token"].as_str().unwrap().to_owned();
        assert_ne!(rt1, rt2);
        // Replay inside the window: accepted with a new token.
        fx.clock.advance_secs(10);
        let (st, v3) = fx.refresh(&rt1);
        assert_eq!(st, 200, "{v3}");
        let rt3 = v3["refresh_token"].as_str().unwrap().to_owned();
        // The first successor is dead now, and presenting it revokes the family.
        assert_eq!(err(&fx.refresh(&rt2).1), "invalid_grant");
        assert_eq!(err(&fx.refresh(&rt3).1), "invalid_grant");
    }

    #[test]
    fn refresh_after_window_revokes() {
        let fx = Fx::new();
        let (_, v) = fx.exchange(&fx.code());
        let rt1 = v["refresh_token"].as_str().unwrap().to_owned();
        let (_, v2) = fx.refresh(&rt1);
        fx.clock.advance_secs(3601);
        assert_eq!(err(&fx.refresh(&rt1).1), "invalid_grant");
        assert_eq!(
            err(&fx.refresh(v2["refresh_token"].as_str().unwrap()).1),
            "invalid_grant"
        );
    }

    #[test]
    fn refresh_input_rules() {
        let fx = Fx::new();
        let (_, v) = fx.exchange(&fx.code());
        let rt = v["refresh_token"].as_str().unwrap();
        // a refresh token is not an access token and vice versa
        assert_eq!(
            err(&fx.refresh(v["access_token"].as_str().unwrap()).1),
            "invalid_grant"
        );
        assert_eq!(err(&fx.refresh("garbage").1), "invalid_grant");
        // another client's id
        let (_, e) = fx.post(&format!(
            "grant_type=refresh_token&refresh_token={rt}&client_id={}",
            enc("https://evil.example/c")
        ));
        assert_eq!(err(&e), "invalid_grant");
        // scope cannot widen
        let (_, e) = fx.post(&format!(
            "grant_type=refresh_token&refresh_token={rt}&scope=mcp+admin"
        ));
        assert_eq!(err(&e), "invalid_scope");
        // resource other than the MCP URL
        let (_, e) = fx.post(&format!(
            "grant_type=refresh_token&refresh_token={rt}&resource={}",
            enc("https://other.example/mcp")
        ));
        assert_eq!(err(&e), "invalid_target");
        // none of those consumed the token
        assert_eq!(
            fx.post(&format!(
                "grant_type=refresh_token&refresh_token={rt}&scope=mcp"
            ))
            .0,
            200
        );
        // missing token
        assert_eq!(
            err(&fx.post("grant_type=refresh_token").1),
            "invalid_request"
        );
    }

    #[test]
    fn concurrent_style_double_refresh_yields_one_successor_per_variant() {
        // Two requests with the same token: the first rotates, the second is a
        // window replay. They get different tokens, and only the later one is live.
        let fx = Fx::new();
        let (_, v) = fx.exchange(&fx.code());
        let rt = v["refresh_token"].as_str().unwrap().to_owned();
        let a = fx.refresh(&rt).1;
        let b = fx.refresh(&rt).1;
        assert_ne!(a["refresh_token"], b["refresh_token"]);
        assert_eq!(
            err(&fx.refresh(a["refresh_token"].as_str().unwrap()).1),
            "invalid_grant"
        );
    }

    #[test]
    fn form_rules() {
        assert_eq!(Form::parse(b"a=1&a=2"), Err(FormError::Duplicate));
        assert!(Form::parse(b"resource=a&resource=b").is_ok());
        assert_eq!(
            Form::parse(&vec![b'a'; MAX_BODY_BYTES + 1]),
            Err(FormError::TooLarge)
        );
        let f = Form::parse(b"x=&y=%20z+w").unwrap();
        assert_eq!(f.get("x"), None);
        assert_eq!(f.get("y"), Some(" z w"));
        // percent-encoded duplicate name is still a duplicate
        assert_eq!(
            Form::parse(b"grant_type=a&grant%5Ftype=b"),
            Err(FormError::Duplicate)
        );
        // multiple resources become invalid_request
        let fx = Fx::new();
        let (st, e) = fx.post(&format!(
            "grant_type=refresh_token&refresh_token=x&resource={}&resource={}",
            enc(MCP),
            enc(MCP)
        ));
        assert_eq!((st, err(&e)), (400, "invalid_request"));
    }

    #[test]
    fn replies_never_contain_secrets_in_errors() {
        let fx = Fx::new();
        let (_, e) = fx.refresh("r.k1.secretsecretsecretsecret.1.0.0.mac");
        assert!(!e.to_string().contains("secretsecret"));
    }
}
