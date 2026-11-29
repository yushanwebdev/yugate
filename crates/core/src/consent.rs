//! The consent request (endpoint E5; threats T2, T4, T8; controls C5 to C8, C13).
//!
//! `/authorize` validates a request and stores it server-side as a
//! [`ConsentRequest`] under a random single-use id. The consent form carries
//! only that id, the chosen profile, the decision and a CSRF token derived
//! from the id. No request parameter ever selects a profile.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::{
    authorize::ValidatedAuthorize,
    b64,
    clock::{Clock, UnixMillis},
    code::{self, CodeRecord},
    rng::Rng,
    store::{CasOutcome, CasStore},
};

pub const CONSENT_TTL_SECS: u64 = 10 * 60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentRequest {
    pub authorize: StoredAuthorize,
    pub created_at: UnixMillis,
    pub used: bool,
}

/// [`ValidatedAuthorize`] in storable form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAuthorize {
    pub client_id: String,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub code_challenge: String,
    pub resource: Option<String>,
    #[serde(default)]
    pub client_doc_hash: Option<String>,
}

impl From<&ValidatedAuthorize> for StoredAuthorize {
    fn from(v: &ValidatedAuthorize) -> Self {
        Self {
            client_id: v.client_id.clone(),
            redirect_uri: v.redirect_uri.clone(),
            state: v.state.clone(),
            code_challenge: v.code_challenge.clone(),
            resource: v.resource.clone(),
            client_doc_hash: v.client_doc_hash.clone(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ConsentError<E> {
    Unknown,
    Expired,
    /// Already decided (a double submit, or a replay).
    AlreadyUsed,
    Store(E),
}

fn key(id: &str) -> String {
    format!("consent:{id}")
}

pub async fn create<S: CasStore>(
    store: &S,
    clock: &impl Clock,
    rng: &impl Rng,
    v: &ValidatedAuthorize,
) -> Result<String, S::Error> {
    let id = b64::encode(&rng.bytes::<16>());
    let rec = ConsentRequest {
        authorize: v.into(),
        created_at: clock.now(),
        used: false,
    };
    let value = serde_json::to_vec(&rec).expect("serializes");
    match store.compare_and_swap(&key(&id), None, value).await? {
        CasOutcome::Written(_) => Ok(id),
        CasOutcome::Conflict => panic!("consent id collision"),
    }
}

/// Read a pending request without consuming it (to render the page).
pub async fn peek<S: CasStore>(
    store: &S,
    clock: &impl Clock,
    id: &str,
) -> Result<ConsentRequest, ConsentError<S::Error>> {
    let row = store
        .get(&key(id))
        .await
        .map_err(ConsentError::Store)?
        .ok_or(ConsentError::Unknown)?;
    let rec: ConsentRequest =
        serde_json::from_slice(&row.value).map_err(|_| ConsentError::Unknown)?;
    if rec.used {
        return Err(ConsentError::AlreadyUsed);
    }
    if clock
        .now()
        .reached(rec.created_at.plus_secs(CONSENT_TTL_SECS))
    {
        return Err(ConsentError::Expired);
    }
    Ok(rec)
}

/// Consume the request: exactly one caller gets it (single use, C13).
pub async fn take<S: CasStore>(
    store: &S,
    clock: &impl Clock,
    id: &str,
) -> Result<ConsentRequest, ConsentError<S::Error>> {
    let row = store
        .get(&key(id))
        .await
        .map_err(ConsentError::Store)?
        .ok_or(ConsentError::Unknown)?;
    let mut rec: ConsentRequest =
        serde_json::from_slice(&row.value).map_err(|_| ConsentError::Unknown)?;
    if rec.used {
        return Err(ConsentError::AlreadyUsed);
    }
    let expired = clock
        .now()
        .reached(rec.created_at.plus_secs(CONSENT_TTL_SECS));
    rec.used = true;
    let value = serde_json::to_vec(&rec).expect("serializes");
    match store
        .compare_and_swap(&key(id), Some(row.version), value)
        .await
        .map_err(ConsentError::Store)?
    {
        CasOutcome::Conflict => Err(ConsentError::AlreadyUsed),
        CasOutcome::Written(_) if expired => Err(ConsentError::Expired),
        CasOutcome::Written(_) => {
            rec.used = false;
            Ok(rec)
        }
    }
}

/// Approve: mint the code bound to client, redirect, PKCE challenge, and the
/// profile the owner picked on the page.
pub async fn approve<S: CasStore>(
    store: &S,
    clock: &impl Clock,
    rng: &impl Rng,
    req: &ConsentRequest,
    profile: &str,
    profile_version: u32,
) -> Result<String, S::Error> {
    code::issue(
        store,
        rng,
        CodeRecord {
            client_id: req.authorize.client_id.clone(),
            redirect_uri: req.authorize.redirect_uri.clone(),
            profile: profile.to_owned(),
            profile_version,
            challenge: req.authorize.code_challenge.clone(),
            resource: req.authorize.resource.clone(),
            issued_at: clock.now(),
            redeemed_family: None,
            used: false,
            client_doc_hash: req.authorize.client_doc_hash.clone(),
        },
    )
    .await
}

type HmacSha256 = Hmac<Sha256>;

fn mac(label: &[u8], key: &[u8], request_id: &str, client_id: &str) -> HmacSha256 {
    let mut m = HmacSha256::new_from_slice(key).expect("any key length");
    m.update(label);
    m.update(
        &u32::try_from(request_id.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    m.update(request_id.as_bytes());
    m.update(client_id.as_bytes());
    m
}

const CSRF: &[u8] = b"yugate/csrf/v1";
const COOKIE: &[u8] = b"yugate/consent-cookie/v1";

/// CSRF token for the consent form: `HMAC(csrf_key, request_id || client_id)`.
/// Binding the client_id means a form cannot be moved to another client's request.
#[must_use]
pub fn csrf_token(csrf_key: &[u8], request_id: &str, client_id: &str) -> String {
    b64::encode(
        &mac(CSRF, csrf_key, request_id, client_id)
            .finalize()
            .into_bytes(),
    )
}

#[must_use]
pub fn verify_csrf(csrf_key: &[u8], request_id: &str, client_id: &str, presented: &str) -> bool {
    b64::decode(presented).is_some_and(|t| {
        mac(CSRF, csrf_key, request_id, client_id)
            .verify_slice(&t)
            .is_ok()
    })
}

/// Name of the consent cookie (C6): `__Host-` so it is Secure, path `/`, host-only.
pub const COOKIE_NAME: &str = "__Host-yugate_consent";

/// Value of the consent cookie set when the consent page is rendered: a MAC
/// over the request id and client id, different from the CSRF token, so the
/// POST must come from the browser that was shown the page.
#[must_use]
pub fn consent_cookie(key: &[u8], request_id: &str, client_id: &str) -> String {
    b64::encode(
        &mac(COOKIE, key, request_id, client_id)
            .finalize()
            .into_bytes(),
    )
}

/// `Set-Cookie` value for the consent cookie (10-minute life, like the request).
#[must_use]
pub fn set_cookie_header(value: &str) -> String {
    format!(
        "{COOKIE_NAME}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={CONSENT_TTL_SECS}"
    )
}

#[must_use]
pub fn verify_consent_cookie(
    key: &[u8],
    request_id: &str,
    client_id: &str,
    presented: &str,
) -> bool {
    b64::decode(presented).is_some_and(|t| {
        mac(COOKIE, key, request_id, client_id)
            .verify_slice(&t)
            .is_ok()
    })
}

/// Find the consent cookie's value in a `Cookie` request header.
#[must_use]
pub fn cookie_from_header(header: &str) -> Option<&str> {
    header.split(';').find_map(|p| {
        let (k, v) = p.trim().split_once('=')?;
        (k == COOKIE_NAME).then_some(v)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Approve,
    Deny,
}

/// Parse the form's `decision` field. Anything else is a refusal to proceed.
#[must_use]
pub fn parse_decision(s: &str) -> Option<Decision> {
    match s {
        "approve" => Some(Decision::Approve),
        "deny" => Some(Decision::Deny),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        clock::ManualClock,
        code::{CodeError, Redemption},
        grant_token::FamilyId,
        rng::TestRng,
        store::{MemStore, block_on_ready as run},
    };

    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    fn validated() -> ValidatedAuthorize {
        ValidatedAuthorize {
            client_id: "https://claude.ai/oauth/mcp-oauth-client-metadata".into(),
            redirect_uri: "https://claude.ai/api/mcp/auth_callback".into(),
            state: Some("st".into()),
            code_challenge: CHALLENGE.into(),
            resource: Some("https://gw.example.org/mcp".into()),
            ignored_scopes: vec![],
            client_doc_hash: Some("dochash".into()),
        }
    }

    #[test]
    fn single_use_and_double_submit() {
        let (store, clock, rng) = (MemStore::default(), ManualClock::at(0), TestRng::seeded(3));
        let id = run(create(&store, &clock, &rng, &validated())).unwrap();
        assert!(run(peek(&store, &clock, &id)).is_ok());
        let req = run(take(&store, &clock, &id)).unwrap();
        assert_eq!(req.authorize.client_id, validated().client_id);
        assert!(matches!(
            run(take(&store, &clock, &id)),
            Err(ConsentError::AlreadyUsed)
        ));
        assert!(matches!(
            run(peek(&store, &clock, &id)),
            Err(ConsentError::AlreadyUsed)
        ));
        assert!(matches!(
            run(take(&store, &clock, "nope")),
            Err(ConsentError::Unknown)
        ));
    }

    #[test]
    fn expires_at_ten_minutes() {
        let (store, clock, rng) = (MemStore::default(), ManualClock::at(0), TestRng::seeded(3));
        let id = run(create(&store, &clock, &rng, &validated())).unwrap();
        clock.advance_secs(CONSENT_TTL_SECS - 1);
        assert!(run(peek(&store, &clock, &id)).is_ok());
        clock.advance_secs(1);
        assert!(matches!(
            run(peek(&store, &clock, &id)),
            Err(ConsentError::Expired)
        ));
        assert!(matches!(
            run(take(&store, &clock, &id)),
            Err(ConsentError::Expired)
        ));
    }

    #[test]
    fn approved_code_carries_the_chosen_profile_only() {
        let (store, clock, rng) = (MemStore::default(), ManualClock::at(0), TestRng::seeded(3));
        let id = run(create(&store, &clock, &rng, &validated())).unwrap();
        let req = run(take(&store, &clock, &id)).unwrap();
        let c = run(approve(&store, &clock, &rng, &req, "read-only", 7)).unwrap();
        let got = run(code::redeem(
            &store,
            &clock,
            Redemption {
                code: &c,
                client_id: &req.authorize.client_id,
                redirect_uri: &req.authorize.redirect_uri,
                code_verifier: Some(VERIFIER),
            },
            &FamilyId::generate(&rng),
        ))
        .unwrap();
        assert_eq!(
            (got.profile.as_str(), got.profile_version),
            ("read-only", 7)
        );
        // Another client cannot redeem it.
        let c2 = run(approve(&store, &clock, &rng, &req, "work", 1)).unwrap();
        let other = run(code::redeem(
            &store,
            &clock,
            Redemption {
                code: &c2,
                client_id: "https://other.example/c",
                redirect_uri: &req.authorize.redirect_uri,
                code_verifier: Some(VERIFIER),
            },
            &FamilyId::generate(&rng),
        ));
        assert!(matches!(other, Err(CodeError::Mismatch)));
    }

    #[test]
    fn csrf_binds_request_and_client() {
        let key = [3u8; 32];
        let t = csrf_token(&key, "req1", "client-a");
        assert!(verify_csrf(&key, "req1", "client-a", &t));
        assert!(!verify_csrf(&key, "req2", "client-a", &t));
        assert!(!verify_csrf(&key, "req1", "client-b", &t));
        assert!(!verify_csrf(&[4u8; 32], "req1", "client-a", &t));
        assert!(!verify_csrf(&key, "req1", "client-a", ""));
        assert!(!verify_csrf(&key, "req1", "client-a", "!!!"));
    }

    #[test]
    fn decision_parsing_is_strict() {
        assert_eq!(parse_decision("approve"), Some(Decision::Approve));
        assert_eq!(parse_decision("deny"), Some(Decision::Deny));
        for s in ["", "Approve", "approve ", "yes", "1"] {
            assert_eq!(parse_decision(s), None);
        }
    }

    #[test]
    fn losing_a_take_race_is_already_used() {
        use crate::store::RaceOnce;
        let (store, clock, rng) = (MemStore::default(), ManualClock::at(0), TestRng::seeded(3));
        let id = run(create(&store, &clock, &rng, &validated())).unwrap();
        let id2 = id.clone();
        let racing = RaceOnce {
            inner: &store,
            hook: std::cell::RefCell::new(Some(Box::new(move |s| {
                run(take(s, &ManualClock::at(0), &id2)).unwrap();
            }))),
        };
        assert_eq!(
            run(take(&racing, &clock, &id)).unwrap_err(),
            ConsentError::AlreadyUsed
        );
        // And exactly one of the two got the request.
        assert_eq!(
            run(take(&store, &clock, &id)).unwrap_err(),
            ConsentError::AlreadyUsed
        );
    }

    #[test]
    fn cookie_is_bound_and_distinct_from_csrf() {
        let key = [3u8; 32];
        let c = consent_cookie(&key, "req1", "client-a");
        assert!(verify_consent_cookie(&key, "req1", "client-a", &c));
        assert!(!verify_consent_cookie(&key, "req1", "client-b", &c));
        assert!(!verify_consent_cookie(&key, "req2", "client-a", &c));
        assert!(!verify_consent_cookie(
            &key,
            "req1",
            "client-a",
            &csrf_token(&key, "req1", "client-a")
        ));
        assert!(!verify_csrf(&key, "req1", "client-a", &c));
        let h = set_cookie_header(&c);
        for part in ["__Host-", "Secure", "HttpOnly", "SameSite=Lax", "Path=/"] {
            assert!(h.contains(part), "{h}");
        }
        assert!(!h.contains("Domain"));
        assert_eq!(
            cookie_from_header(&format!("a=b; {COOKIE_NAME}={c}; z=y")),
            Some(c.as_str())
        );
        assert_eq!(cookie_from_header("a=b"), None);
        assert_eq!(cookie_from_header("evil__Host-yugate_consent=x"), None);
    }
}
