//! Cloudflare Access JWT checks (threats T6, T7; controls C20, C22).
//!
//! The adapter verifies the RS256 signature with Web Crypto against the team's
//! published keys (selected by `kid`) and calls [`check_claims`] on the
//! result. Everything that decides acceptance except the signature lives here.

use serde_json::Value;

use crate::b64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessConfig {
    /// `https://<team>.cloudflareaccess.com`
    pub issuer: String,
    /// The application audience tag (one per Access application: consent and admin differ).
    pub aud: String,
    /// The only identity allowed through.
    pub owner_email: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtError {
    Malformed,
    /// `alg` is not exactly RS256 (rejects `none` and HMAC confusion).
    BadAlg,
    MissingKid,
    BadIssuer,
    BadAudience,
    Expired,
    NotYetValid,
    /// Not the owner, or no email claim (a service-token JWT).
    WrongIdentity,
}

#[derive(Debug, Clone)]
pub struct Parsed {
    pub kid: String,
    /// `header.payload`, the bytes the signature covers.
    pub signing_input: Vec<u8>,
    pub signature: Vec<u8>,
    claims: Value,
}

impl Parsed {
    /// The `email` claim. Meaningful only after [`check_claims`] accepted the token.
    #[must_use]
    pub fn email(&self) -> Option<&str> {
        self.claims.get("email").and_then(Value::as_str)
    }
}

const MAX_JWT_LEN: usize = 8 * 1024;
/// Allowed clock skew for `nbf` and `exp`.
const SKEW_SECS: i64 = 60;

pub fn parse(token: &str) -> Result<Parsed, JwtError> {
    if token.len() > MAX_JWT_LEN {
        return Err(JwtError::Malformed);
    }
    let mut it = token.split('.');
    let (Some(h), Some(p), Some(s), None) = (it.next(), it.next(), it.next(), it.next()) else {
        return Err(JwtError::Malformed);
    };
    let header: Value = serde_json::from_slice(&b64::decode(h).ok_or(JwtError::Malformed)?)
        .map_err(|_| JwtError::Malformed)?;
    let claims: Value = serde_json::from_slice(&b64::decode(p).ok_or(JwtError::Malformed)?)
        .map_err(|_| JwtError::Malformed)?;
    let signature = b64::decode(s).ok_or(JwtError::Malformed)?;
    if header.get("alg").and_then(Value::as_str) != Some("RS256") {
        return Err(JwtError::BadAlg);
    }
    let kid = header
        .get("kid")
        .and_then(Value::as_str)
        .filter(|k| !k.is_empty() && k.len() <= 128)
        .ok_or(JwtError::MissingKid)?
        .to_owned();
    if !claims.is_object() {
        return Err(JwtError::Malformed);
    }
    Ok(Parsed {
        kid,
        signing_input: format!("{h}.{p}").into_bytes(),
        signature,
        claims,
    })
}

/// Check `iss`, `aud`, `exp`, `nbf` and the owner identity. Call only after the signature verified.
pub fn check_claims(p: &Parsed, cfg: &AccessConfig, now_secs: i64) -> Result<(), JwtError> {
    let c = &p.claims;
    if c.get("iss").and_then(Value::as_str) != Some(cfg.issuer.as_str()) {
        return Err(JwtError::BadIssuer);
    }
    let aud_ok = match c.get("aud") {
        Some(Value::String(a)) => a == &cfg.aud,
        Some(Value::Array(list)) => list.iter().any(|a| a.as_str() == Some(cfg.aud.as_str())),
        _ => false,
    };
    if !aud_ok {
        return Err(JwtError::BadAudience);
    }
    let exp = c
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or(JwtError::Expired)?;
    if now_secs >= exp.saturating_add(SKEW_SECS) {
        return Err(JwtError::Expired);
    }
    if let Some(nbf) = c.get("nbf") {
        let nbf = nbf.as_i64().ok_or(JwtError::Malformed)?;
        if now_secs < nbf.saturating_sub(SKEW_SECS) {
            return Err(JwtError::NotYetValid);
        }
    }
    // Service-token JWTs carry `common_name` and no `email`; both are refused.
    if c.get("common_name").is_some() {
        return Err(JwtError::WrongIdentity);
    }
    match c.get("email").and_then(Value::as_str) {
        Some(e) if e.eq_ignore_ascii_case(&cfg.owner_email) => Ok(()),
        _ => Err(JwtError::WrongIdentity),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cfg() -> AccessConfig {
        AccessConfig {
            issuer: "https://team.cloudflareaccess.com".into(),
            aud: "aud-consent".into(),
            owner_email: "owner@example.invalid".into(),
        }
    }

    fn jwt(header: &Value, claims: &Value) -> String {
        format!(
            "{}.{}.{}",
            b64::encode(header.to_string().as_bytes()),
            b64::encode(claims.to_string().as_bytes()),
            b64::encode(b"sig")
        )
    }

    fn good_claims() -> Value {
        json!({"iss": "https://team.cloudflareaccess.com", "aud": ["aud-consent"], "exp": 2000, "nbf": 1000, "email": "Owner@Example.invalid"})
    }

    fn parsed(h: &Value, c: &Value) -> Parsed {
        parse(&jwt(h, c)).unwrap()
    }

    #[test]
    fn accepts_the_owner() {
        let p = parsed(&json!({"alg": "RS256", "kid": "k1"}), &good_claims());
        assert_eq!(p.kid, "k1");
        assert_eq!(check_claims(&p, &cfg(), 1500), Ok(()));
        // String audience works too.
        let mut c = good_claims();
        c["aud"] = json!("aud-consent");
        assert_eq!(
            check_claims(
                &parsed(&json!({"alg": "RS256", "kid": "k1"}), &c),
                &cfg(),
                1500
            ),
            Ok(())
        );
    }

    #[test]
    fn header_rules() {
        for alg in ["none", "HS256", "rs256", "RS512", "ES256"] {
            assert_eq!(
                parse(&jwt(&json!({"alg": alg, "kid": "k"}), &good_claims())).unwrap_err(),
                JwtError::BadAlg,
                "{alg}"
            );
        }
        assert_eq!(
            parse(&jwt(&json!({"alg": "RS256"}), &good_claims())).unwrap_err(),
            JwtError::MissingKid
        );
        assert_eq!(
            parse(&jwt(&json!({"alg": "RS256", "kid": ""}), &good_claims())).unwrap_err(),
            JwtError::MissingKid
        );
        assert_eq!(parse("a.b").unwrap_err(), JwtError::Malformed);
        assert_eq!(parse("a.b.c.d").unwrap_err(), JwtError::Malformed);
        assert_eq!(parse(&"a".repeat(9000)).unwrap_err(), JwtError::Malformed);
    }

    #[test]
    fn claim_rules() {
        let h = json!({"alg": "RS256", "kid": "k"});
        let check = |mutate: &dyn Fn(&mut Value), now: i64| {
            let mut c = good_claims();
            mutate(&mut c);
            check_claims(&parsed(&h, &c), &cfg(), now)
        };
        assert_eq!(
            check(
                &|c| c["iss"] = json!("https://evil.cloudflareaccess.com"),
                1500
            ),
            Err(JwtError::BadIssuer)
        );
        assert_eq!(
            check(&|c| c["aud"] = json!(["admin-aud"]), 1500),
            Err(JwtError::BadAudience)
        );
        assert_eq!(
            check(
                &|c| {
                    c.as_object_mut().unwrap().remove("aud");
                },
                1500
            ),
            Err(JwtError::BadAudience)
        );
        assert_eq!(check(&|_| {}, 2000 + SKEW_SECS), Err(JwtError::Expired));
        assert_eq!(check(&|_| {}, 2000 + SKEW_SECS - 1), Ok(()));
        assert_eq!(
            check(
                &|c| {
                    c.as_object_mut().unwrap().remove("exp");
                },
                1500
            ),
            Err(JwtError::Expired)
        );
        assert_eq!(
            check(&|_| {}, 1000 - SKEW_SECS - 1),
            Err(JwtError::NotYetValid)
        );
        assert_eq!(
            check(&|c| c["email"] = json!("other@example.invalid"), 1500),
            Err(JwtError::WrongIdentity)
        );
        assert_eq!(
            check(
                &|c| {
                    c.as_object_mut().unwrap().remove("email");
                },
                1500
            ),
            Err(JwtError::WrongIdentity)
        );
        // A service-token JWT is refused even if it somehow carried the owner's email.
        assert_eq!(
            check(&|c| c["common_name"] = json!("abc.access"), 1500),
            Err(JwtError::WrongIdentity)
        );
        assert_eq!(
            check(&|c| c["email"] = json!(["owner@example.invalid"]), 1500),
            Err(JwtError::WrongIdentity)
        );
    }
}
