//! Authorization codes (threat T9, control C24; endpoint E6).
//!
//! A code is 32 random bytes. Only its SHA-256 is stored, under
//! `code:<hex hash>`. Redemption is one compare-and-swap that flips `used`;
//! exactly one caller can win. Codes live 60 s, are bound to the client_id,
//! redirect_uri, profile and PKCE challenge, and a second redemption reports
//! the family the first one created so the caller can revoke it.

use serde::{Deserialize, Serialize};

use crate::{
    b64,
    clock::{Clock, UnixMillis},
    grant_token::FamilyId,
    pkce,
    rng::Rng,
    store::{CasOutcome, CasStore},
};

pub const CODE_TTL_SECS: u64 = 60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeRecord {
    pub client_id: String,
    pub redirect_uri: String,
    pub profile: String,
    pub profile_version: u32,
    pub challenge: String,
    pub resource: Option<String>,
    pub issued_at: UnixMillis,
    /// Set by the winning redemption.
    pub redeemed_family: Option<FamilyId>,
    pub used: bool,
    #[serde(default)]
    pub client_doc_hash: Option<String>,
}

/// What a client presents at the token endpoint.
#[derive(Debug, Clone, Copy)]
pub struct Redemption<'a> {
    pub code: &'a str,
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub code_verifier: Option<&'a str>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CodeError<E> {
    /// No such code. Answer `invalid_grant`.
    Unknown,
    /// Past its 60 s lifetime. Answer `invalid_grant`.
    Expired,
    /// Already redeemed; the family the first redemption created (if recorded)
    /// must be revoked, and the answer is `invalid_grant`.
    Reused { family: Option<FamilyId> },
    /// client_id, redirect_uri or PKCE did not match. The code is burned.
    Mismatch,
    /// The store failed.
    Store(E),
}

fn key(code: &str) -> String {
    let h = sha2_hex(code.as_bytes());
    format!("code:{h}")
}

fn sha2_hex(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(b).iter().fold(String::new(), |mut s, x| {
        use std::fmt::Write;
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// Create a code for an approved consent. Returns the value to send in the redirect.
pub async fn issue<S: CasStore>(
    store: &S,
    rng: &impl Rng,
    record: CodeRecord,
) -> Result<String, S::Error> {
    let code = b64::encode(&rng.bytes::<32>());
    let value = serde_json::to_vec(&record).expect("record serializes");
    match store.compare_and_swap(&key(&code), None, value).await? {
        CasOutcome::Written(_) => Ok(code),
        // 256 random bits colliding means the RNG is broken; do not retry.
        CasOutcome::Conflict => panic!("authorization code collision"),
    }
}

/// Redeem a code. `new_family` is the id the caller will give the grant if
/// this succeeds; it is recorded so a later reuse can find and revoke it.
pub async fn redeem<S: CasStore>(
    store: &S,
    clock: &impl Clock,
    r: Redemption<'_>,
    new_family: &FamilyId,
) -> Result<CodeRecord, CodeError<S::Error>> {
    let k = key(r.code);
    let Some(row) = store.get(&k).await.map_err(CodeError::Store)? else {
        return Err(CodeError::Unknown);
    };
    let mut rec: CodeRecord = serde_json::from_slice(&row.value).map_err(|_| CodeError::Unknown)?;
    if rec.used {
        return Err(CodeError::Reused {
            family: rec.redeemed_family,
        });
    }
    let expired = clock.now().reached(rec.issued_at.plus_secs(CODE_TTL_SECS));
    let bound = rec.client_id == r.client_id && rec.redirect_uri == r.redirect_uri;
    let pkce_ok = r
        .code_verifier
        .is_some_and(|v| pkce::verify(v, &rec.challenge));
    // Burn the code on every outcome, so one guess is all anyone gets.
    let was = rec.clone();
    rec.used = true;
    if !expired && bound && pkce_ok {
        rec.redeemed_family = Some(new_family.clone());
    }
    let value = serde_json::to_vec(&rec).expect("record serializes");
    match store
        .compare_and_swap(&k, Some(row.version), value)
        .await
        .map_err(CodeError::Store)?
    {
        CasOutcome::Conflict => {
            // Lost a race with another redeemer: that one owns the code.
            let again = store.get(&k).await.map_err(CodeError::Store)?;
            let family = again
                .and_then(|r| serde_json::from_slice::<CodeRecord>(&r.value).ok())
                .and_then(|r| r.redeemed_family);
            Err(CodeError::Reused { family })
        }
        CasOutcome::Written(_) if expired => Err(CodeError::Expired),
        CasOutcome::Written(_) if !bound || !pkce_ok => Err(CodeError::Mismatch),
        CasOutcome::Written(_) => Ok(was),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        clock::ManualClock,
        rng::TestRng,
        store::{MemStore, block_on_ready as run},
    };

    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    fn rec(now: UnixMillis) -> CodeRecord {
        CodeRecord {
            client_id: "https://claude.ai/oauth/mcp-oauth-client-metadata".into(),
            redirect_uri: "https://claude.ai/api/mcp/auth_callback".into(),
            profile: "work".into(),
            profile_version: 3,
            challenge: CHALLENGE.into(),
            resource: Some("https://gw.example.org/mcp".into()),
            issued_at: now,
            redeemed_family: None,
            used: false,
            client_doc_hash: None,
        }
    }

    fn red<'a>(code: &'a str) -> Redemption<'a> {
        Redemption {
            code,
            client_id: "https://claude.ai/oauth/mcp-oauth-client-metadata",
            redirect_uri: "https://claude.ai/api/mcp/auth_callback",
            code_verifier: Some(VERIFIER),
        }
    }

    fn setup() -> (MemStore, ManualClock, TestRng, FamilyId, String) {
        let store = MemStore::default();
        let clock = ManualClock::at(1_000_000);
        let rng = TestRng::seeded(5);
        let fam = FamilyId::generate(&rng);
        let code = run(issue(&store, &rng, rec(clock.now()))).unwrap();
        (store, clock, rng, fam, code)
    }

    #[test]
    fn redeems_once_and_reuse_names_the_family() {
        let (store, clock, _rng, fam, code) = setup();
        let got = run(redeem(&store, &clock, red(&code), &fam)).unwrap();
        assert_eq!((got.profile.as_str(), got.profile_version), ("work", 3));
        assert_eq!(
            run(redeem(
                &store,
                &clock,
                red(&code),
                &FamilyId::generate(&TestRng::seeded(9))
            )),
            Err(CodeError::Reused { family: Some(fam) })
        );
    }

    #[test]
    fn unknown_and_expired() {
        let (store, clock, _rng, fam, code) = setup();
        assert_eq!(
            run(redeem(&store, &clock, red("nope"), &fam)),
            Err(CodeError::Unknown)
        );
        clock.advance_secs(CODE_TTL_SECS - 1);
        // Still valid one second before the deadline; the boundary itself is dead.
        let (s2, c2, _r2, f2, code2) = setup();
        c2.advance_secs(CODE_TTL_SECS);
        assert_eq!(
            run(redeem(&s2, &c2, red(&code2), &f2)),
            Err(CodeError::Expired)
        );
        assert!(run(redeem(&store, &clock, red(&code), &fam)).is_ok());
    }

    #[test]
    fn mismatches_burn_the_code() {
        for tweak in 0..4 {
            let (store, clock, _rng, fam, code) = setup();
            let mut r = red(&code);
            match tweak {
                0 => r.client_id = "https://evil.example/client",
                1 => r.redirect_uri = "https://evil.example/cb",
                2 => r.code_verifier = Some("a".repeat(43).leak()),
                _ => r.code_verifier = None,
            }
            assert_eq!(
                run(redeem(&store, &clock, r, &fam)),
                Err(CodeError::Mismatch),
                "tweak {tweak}"
            );
            // The legitimate redemption now fails: one guess only.
            assert!(matches!(
                run(redeem(&store, &clock, red(&code), &fam)),
                Err(CodeError::Reused { family: None })
            ));
        }
    }

    #[test]
    fn only_the_hash_is_stored() {
        let (store, _clock, _rng, _fam, code) = setup();
        let plain_key = format!("code:{code}");
        assert!(run(store.get(&plain_key)).unwrap().is_none());
        assert!(run(store.get(&key(&code))).unwrap().is_some());
    }

    #[test]
    fn codes_are_distinct() {
        let store = MemStore::default();
        let rng = TestRng::seeded(1);
        let now = UnixMillis(0);
        let a = run(issue(&store, &rng, rec(now))).unwrap();
        let b = run(issue(&store, &rng, rec(now))).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn losing_a_redemption_race_reports_the_winners_family() {
        use crate::store::RaceOnce;
        let (store, clock, _rng, fam, code) = setup();
        let winner = FamilyId::generate(&TestRng::seeded(77));
        let w = winner.clone();
        let code2 = code.clone();
        let racing = RaceOnce {
            inner: &store,
            hook: std::cell::RefCell::new(Some(Box::new(move |s| {
                // The competing request redeems after our read, before our write.
                run(redeem(s, &ManualClock::at(1_000_000), red(&code2), &w)).unwrap();
            }))),
        };
        assert_eq!(
            run(redeem(&racing, &clock, red(&code), &fam)),
            Err(CodeError::Reused {
                family: Some(winner)
            })
        );
    }
}
