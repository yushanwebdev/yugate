//! Grant persistence: create, refresh, authenticate and revoke a [`Family`]
//! through a [`CasStore`] (endpoints E6, E7, E10; controls C14 to C19).
//!
//! The family lives under one key in the grant's own store (the Durable
//! Object's SQLite in production, a [`MemStore`](crate::store::MemStore) in
//! tests). Every transition is a read, a pure decision from [`family`], and a
//! compare-and-swap write; a lost race re-reads and decides again, so two
//! concurrent refreshes of one token can never both rotate it.

use crate::{
    clock::Clock,
    family::{self, AccessError, Family, RefreshDecision, RejectReason, RevokeReason, TokenPair},
    grant_token::{Claims, Kind, TokenKeys},
    store::{CasOutcome, CasStore},
    token::DownstreamToken,
};

const KEY: &str = "family";
/// A lost CAS race is retried this many times, then the request fails closed. Each loss means
/// another request made progress, so this bounds a burst of concurrent refreshes of one grant.
const MAX_ATTEMPTS: usize = 48;
/// The idle clock is advanced at most this often by authenticated calls.
const TOUCH_EVERY_SECS: u64 = 5 * 60;

/// Where the grant's [`Family`] is stored: one store per family.
pub trait GrantStores {
    type Store: CasStore;
    fn for_family(&self, id: &crate::grant_token::FamilyId) -> Self::Store;

    /// Called once after a new family was stored, so the adapter can keep an
    /// index of grants for the admin screens. Best effort: failures are not reported.
    #[allow(async_fn_in_trait)]
    async fn created(&self, _family: &Family) {}

    /// Whether the profile version a grant belongs to still exists and is
    /// active. Asked on every refresh and when a code is redeemed, so a grant on
    /// a deleted or deactivated version ends (`invalid_grant`) instead of
    /// refreshing tokens that `/mcp` will refuse (C36). `Err` answers 503.
    ///
    /// Ending the grant is permanent: re-activating the version later does not
    /// revive it, and the client consents again. Deactivation is a kill switch,
    /// not a pause. There is no default, so an implementation cannot skip the check.
    #[allow(async_fn_in_trait)]
    async fn profile_active(&self, profile: &str, version: u32) -> Result<bool, ()>;
}

#[derive(Debug)]
pub enum OpError<E> {
    Store(E),
    /// Every attempt lost a race. Answer 503, never grant.
    Contended,
    /// The stored family could not be parsed.
    Corrupt,
}

async fn load<S: CasStore>(s: &S) -> Result<Option<(Family, u64)>, OpError<S::Error>> {
    match s.get(KEY).await.map_err(OpError::Store)? {
        None => Ok(None),
        Some(v) => Ok(Some((
            serde_json::from_slice(&v.value).map_err(|_| OpError::Corrupt)?,
            v.version,
        ))),
    }
}

fn encode(f: &Family) -> Vec<u8> {
    serde_json::to_vec(f).expect("family serializes")
}

/// Store a new family. Fails (returns `false`) if one already exists.
pub async fn create<S: CasStore>(s: &S, f: &Family) -> Result<bool, S::Error> {
    Ok(matches!(
        s.compare_and_swap(KEY, None, encode(f)).await?,
        CasOutcome::Written(_)
    ))
}

#[derive(Debug)]
pub enum RefreshResult {
    /// Persisted; here are the tokens to return.
    Issued(Box<Family>, TokenPair),
    /// Answer `invalid_grant`.
    Rejected(RejectReason),
    /// The family was revoked by this request (reuse). Answer `invalid_grant`.
    Revoked(RevokeReason),
}

/// Apply a refresh request for MAC-verified `claims`.
pub async fn refresh<S: CasStore>(
    s: &S,
    keys: &TokenKeys,
    clock: &impl Clock,
    claims: &Claims,
) -> Result<RefreshResult, OpError<S::Error>> {
    for _ in 0..MAX_ATTEMPTS {
        let Some((f, version)) = load(s).await? else {
            return Ok(RefreshResult::Rejected(RejectReason::WrongFamily));
        };
        let now = clock.now();
        let (next, outcome) = match family::refresh(&f, claims, now) {
            RefreshDecision::Reject(r) => return Ok(RefreshResult::Rejected(r)),
            RefreshDecision::Rotated(n) | RefreshDecision::Replayed(n) => (n, None),
            RefreshDecision::Revoke(n, why) => (n, Some(why)),
        };
        match s
            .compare_and_swap(KEY, Some(version), encode(&next))
            .await
            .map_err(OpError::Store)?
        {
            CasOutcome::Conflict => {}
            CasOutcome::Written(_) => {
                return Ok(match outcome {
                    Some(why) => RefreshResult::Revoked(why),
                    None => {
                        let pair = family::issue_pair(keys, &next, now);
                        RefreshResult::Issued(Box::new(next), pair)
                    }
                });
            }
        }
    }
    Err(OpError::Contended)
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuthFail {
    /// Bad MAC, wrong kind, unknown family, revoked, expired or superseded.
    /// All answer 401 `invalid_token`; the cause is for the audit log only.
    Invalid(Option<AccessError>),
}

/// Authenticate a bearer access token against its family (E10).
pub async fn authenticate<S: CasStore>(
    s: &S,
    clock: &impl Clock,
    claims: &Claims,
) -> Result<Result<Family, AuthFail>, OpError<S::Error>> {
    debug_assert_eq!(claims.kind, Kind::Access);
    let Some((f, version)) = load(s).await? else {
        return Ok(Err(AuthFail::Invalid(None)));
    };
    let now = clock.now();
    if let Err(e) = family::check_access(&f, claims, now) {
        return Ok(Err(AuthFail::Invalid(Some(e))));
    }
    // Keep the idle clock moving without a write on every call. Losing this
    // race is harmless: whoever won wrote a fresher value.
    if now.0.saturating_sub(f.last_used_at.0) >= TOUCH_EVERY_SECS * 1000 {
        let t = f.touched(now);
        let _ = s.compare_and_swap(KEY, Some(version), encode(&t)).await;
        return Ok(Ok(t));
    }
    Ok(Ok(f))
}

/// Revoke a family. Idempotent; a missing family is not an error.
/// Returns whether anything changed.
pub async fn revoke<S: CasStore>(
    s: &S,
    clock: &impl Clock,
    reason: RevokeReason,
) -> Result<bool, OpError<S::Error>> {
    for _ in 0..MAX_ATTEMPTS {
        let Some((f, version)) = load(s).await? else {
            return Ok(false);
        };
        if f.is_revoked() {
            return Ok(false);
        }
        let n = f.revoked(reason, clock.now());
        if let CasOutcome::Written(_) = s
            .compare_and_swap(KEY, Some(version), encode(&n))
            .await
            .map_err(OpError::Store)?
        {
            return Ok(true);
        }
    }
    Err(OpError::Contended)
}

/// Read a family without changing it (admin, `/revoke` ownership check).
pub async fn get<S: CasStore>(s: &S) -> Result<Option<Family>, OpError<S::Error>> {
    Ok(load(s).await?.map(|(f, _)| f))
}

/// Verify a presented bearer or refresh token string against the keys.
#[must_use]
pub fn verify(keys: &TokenKeys, raw: &str, kind: Kind) -> Option<Claims> {
    let c = keys.verify(&DownstreamToken::from_presented(raw.to_owned()))?;
    (c.kind == kind).then_some(c)
}

/// In-memory [`GrantStores`] for tests (here and in the adapter's native tests).
#[doc(hidden)]
#[derive(Default)]
pub struct MemGrants(
    std::cell::RefCell<std::collections::BTreeMap<String, std::rc::Rc<crate::store::MemStore>>>,
    std::cell::RefCell<Vec<(String, u32)>>,
);

impl MemGrants {
    /// Test hook: mark a profile version as deleted or deactivated.
    pub fn deactivate(&self, profile: &str, version: u32) {
        self.1.borrow_mut().push((profile.to_owned(), version));
    }
}

#[doc(hidden)]
pub struct MemFamilyStore(std::rc::Rc<crate::store::MemStore>);

impl CasStore for MemFamilyStore {
    type Error = std::convert::Infallible;
    async fn get(&self, k: &str) -> Result<Option<crate::store::Versioned>, Self::Error> {
        self.0.get(k).await
    }
    async fn compare_and_swap(
        &self,
        k: &str,
        e: Option<u64>,
        v: Vec<u8>,
    ) -> Result<CasOutcome, Self::Error> {
        self.0.compare_and_swap(k, e, v).await
    }
}

impl GrantStores for MemGrants {
    type Store = MemFamilyStore;
    fn for_family(&self, id: &crate::grant_token::FamilyId) -> MemFamilyStore {
        MemFamilyStore(
            self.0
                .borrow_mut()
                .entry(id.as_str().to_owned())
                .or_default()
                .clone(),
        )
    }
    async fn profile_active(&self, profile: &str, version: u32) -> Result<bool, ()> {
        Ok(!self
            .1
            .borrow()
            .iter()
            .any(|(p, v)| p == profile && *v == version))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        clock::ManualClock,
        grant_token::FamilyId,
        rng::TestRng,
        store::{MemStore, block_on_ready as run},
    };

    fn keys() -> TokenKeys {
        TokenKeys::new("k1", vec![("k1".into(), vec![7u8; 32])]).unwrap()
    }

    fn setup() -> (MemStore, ManualClock, Family) {
        let clock = ManualClock::at(1_000_000);
        let id = FamilyId::generate(&TestRng::seeded(1));
        let f = Family::create(id, "https://claude.ai/c", "work", 2, None, clock.now());
        let s = MemStore::default();
        assert!(run(create(&s, &f)).unwrap());
        (s, clock, f)
    }

    fn claims_of(keys: &TokenKeys, t: &DownstreamToken) -> Claims {
        keys.verify(&DownstreamToken::from_presented(t.expose().to_owned()))
            .unwrap()
    }

    #[test]
    fn create_is_once() {
        let (s, _c, f) = setup();
        assert!(!run(create(&s, &f)).unwrap());
    }

    #[test]
    fn rotate_then_replay_then_reuse() {
        let (s, clock, f) = setup();
        let k = keys();
        let first = family::issue_pair(&k, &f, clock.now());
        let rc = claims_of(&k, &first.refresh_token);

        let RefreshResult::Issued(f2, p2) = run(refresh(&s, &k, &clock, &rc)).unwrap() else {
            panic!("rotated")
        };
        assert_eq!((f2.seq, f2.variant), (2, 0));
        // The client lost p2; replay inside the window gets a new variant.
        clock.advance_secs(30);
        let RefreshResult::Issued(f3, p3) = run(refresh(&s, &k, &clock, &rc)).unwrap() else {
            panic!("replayed")
        };
        assert_eq!((f3.seq, f3.variant), (2, 1));
        // The lost variant is now dead; presenting it revokes.
        let dead = claims_of(&k, &p2.refresh_token);
        assert!(matches!(
            run(refresh(&s, &k, &clock, &dead)).unwrap(),
            RefreshResult::Revoked(RevokeReason::DeadVariant)
        ));
        // And nothing, including the newest token, works afterwards.
        let live = claims_of(&k, &p3.refresh_token);
        assert!(matches!(
            run(refresh(&s, &k, &clock, &live)).unwrap(),
            RefreshResult::Rejected(RejectReason::Revoked)
        ));
        let acc = claims_of(&k, &p3.access_token);
        assert!(run(authenticate(&s, &clock, &acc)).unwrap().is_err());
    }

    #[test]
    fn unknown_family_rejects() {
        let (_s, clock, f) = setup();
        let empty = MemStore::default();
        let k = keys();
        let rc = claims_of(&k, &family::issue_pair(&k, &f, clock.now()).refresh_token);
        assert!(matches!(
            run(refresh(&empty, &k, &clock, &rc)).unwrap(),
            RefreshResult::Rejected(RejectReason::WrongFamily)
        ));
    }

    #[test]
    fn authenticate_and_idle_touch() {
        let (s, clock, f) = setup();
        let k = keys();
        let pair = family::issue_pair(&k, &f, clock.now());
        let ac = claims_of(&k, &pair.access_token);
        assert!(run(authenticate(&s, &clock, &ac)).unwrap().is_ok());
        clock.advance_secs(TOUCH_EVERY_SECS + 1);
        let got = run(authenticate(&s, &clock, &ac)).unwrap().unwrap();
        assert_eq!(got.last_used_at, clock.now());
        assert_eq!(run(get(&s)).unwrap().unwrap().last_used_at, clock.now());
        // Past the token's own expiry.
        clock.advance_secs(family::ACCESS_TTL_SECS);
        assert_eq!(
            run(authenticate(&s, &clock, &ac)).unwrap(),
            Err(AuthFail::Invalid(Some(AccessError::Expired)))
        );
    }

    #[test]
    fn revoke_is_idempotent() {
        let (s, clock, _f) = setup();
        assert!(run(revoke(&s, &clock, RevokeReason::ClientRevoked)).unwrap());
        assert!(!run(revoke(&s, &clock, RevokeReason::AdminRevoked)).unwrap());
        let f = run(get(&s)).unwrap().unwrap();
        assert!(matches!(
            f.status,
            family::Status::Revoked {
                reason: RevokeReason::ClientRevoked,
                ..
            }
        ));
        assert!(
            !run(revoke(
                &MemStore::default(),
                &clock,
                RevokeReason::AdminRevoked
            ))
            .unwrap()
        );
    }

    #[test]
    fn verify_checks_kind() {
        let (_s, clock, f) = setup();
        let k = keys();
        let p = family::issue_pair(&k, &f, clock.now());
        assert!(verify(&k, p.access_token.expose(), Kind::Access).is_some());
        assert!(verify(&k, p.access_token.expose(), Kind::Refresh).is_none());
        assert!(verify(&k, "garbage", Kind::Access).is_none());
    }
}
