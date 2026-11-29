//! The refresh-token family: the state machine behind `/token` refresh and
//! bearer validation (threat T5, controls C14 to C19; `docs/decisions.md` DD1).
//!
//! The grant's Durable Object loads a [`Family`], calls [`refresh`] or
//! [`check_access`] and, for the new state a decision returns, persists it in
//! one transaction before replying. Nothing here touches storage or time
//! except through its arguments.

use serde::{Deserialize, Serialize};

use crate::{
    clock::UnixMillis,
    grant_token::{Claims, FamilyId, Kind, TokenKeys},
    token::DownstreamToken,
};

/// A replay of the previous refresh token is accepted for this long after the rotation.
pub const WINDOW_SECS: u64 = 60 * 60;
/// Idle expiry (C19).
pub const IDLE_SECS: u64 = 30 * 24 * 60 * 60;
/// Absolute expiry (C19).
pub const ABSOLUTE_SECS: u64 = 90 * 24 * 60 * 60;
/// Access-token lifetime.
pub const ACCESS_TTL_SECS: u64 = 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RevokeReason {
    /// A superseded refresh token was presented outside the window (C17).
    RefreshReuse,
    /// A dead variant of the current refresh token was presented.
    DeadVariant,
    /// An authorization code was redeemed twice (C24).
    CodeReuse,
    /// The client revoked through `/revoke` (D4).
    ClientRevoked,
    /// The owner revoked in admin.
    AdminRevoked,
    /// The profile was deleted (C36).
    ProfileDeleted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    Active,
    Revoked {
        reason: RevokeReason,
        at: UnixMillis,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Family {
    pub id: FamilyId,
    pub client_id: String,
    pub profile: String,
    pub profile_version: u32,
    /// Canonical resource the grant was issued for, if the client sent one.
    pub resource: Option<String>,
    pub created_at: UnixMillis,
    pub last_used_at: UnixMillis,
    /// Latest issued sequence.
    pub seq: u64,
    /// Current variant of `seq`.
    pub variant: u32,
    /// The variant of `seq - 1` that was rotated away (the one a replay must present).
    pub prev_variant: u32,
    /// When `seq - 1` was rotated into `seq` (start of the window).
    pub rotated_at: UnixMillis,
    pub status: Status,
    /// Hash of the client's metadata document the owner consented to (C23).
    #[serde(default)]
    pub client_doc_hash: Option<String>,
}

impl Family {
    /// A new family whose first pair is `(seq 1, variant 0)`.
    #[must_use]
    pub fn create(
        id: FamilyId,
        client_id: &str,
        profile: &str,
        profile_version: u32,
        resource: Option<String>,
        now: UnixMillis,
    ) -> Self {
        Self {
            id,
            client_id: client_id.to_owned(),
            profile: profile.to_owned(),
            profile_version,
            resource,
            created_at: now,
            last_used_at: now,
            seq: 1,
            variant: 0,
            prev_variant: 0,
            rotated_at: now,
            status: Status::Active,
            client_doc_hash: None,
        }
    }

    #[must_use]
    pub fn is_revoked(&self) -> bool {
        matches!(self.status, Status::Revoked { .. })
    }

    fn absolute_deadline(&self) -> UnixMillis {
        self.created_at.plus_secs(ABSOLUTE_SECS)
    }

    fn idle_deadline(&self) -> UnixMillis {
        self.last_used_at.plus_secs(IDLE_SECS)
    }

    fn expired(&self, now: UnixMillis) -> bool {
        now.reached(self.absolute_deadline()) || now.reached(self.idle_deadline())
    }

    /// Mark the family revoked (idempotent: the first reason wins).
    #[must_use]
    pub fn revoked(&self, reason: RevokeReason, now: UnixMillis) -> Self {
        let mut f = self.clone();
        if !f.is_revoked() {
            f.status = Status::Revoked { reason, at: now };
        }
        f
    }

    /// Record use (keeps the idle clock moving).
    #[must_use]
    pub fn touched(&self, now: UnixMillis) -> Self {
        let mut f = self.clone();
        if now > f.last_used_at {
            f.last_used_at = now;
        }
        f
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    /// The token is not for this family, or is not a refresh token.
    WrongFamily,
    Revoked,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshDecision {
    /// Normal rotation. Persist `family`, then issue the pair for its `(seq, variant)`.
    Rotated(Family),
    /// The previous token was replayed inside the window. Persist `family`,
    /// then issue the pair for its `(seq, variant)` (a new variant).
    Replayed(Family),
    /// Reuse outside what the rule allows. Persist `family` (now revoked) and answer `invalid_grant`.
    Revoke(Family, RevokeReason),
    /// Answer `invalid_grant`; nothing to persist.
    Reject(RejectReason),
}

/// Decide a refresh request. `claims` must come from [`TokenKeys::verify`].
///
/// This is a pure decision about one snapshot of the family. The caller must
/// persist the returned state with a compare-and-swap against the version it
/// read (`grant_ops::refresh` does, and retries on a lost race); applying a
/// decision over a newer state would regress it.
#[must_use]
pub fn refresh(f: &Family, claims: &Claims, now: UnixMillis) -> RefreshDecision {
    if claims.kind != Kind::Refresh || claims.family != f.id {
        return RefreshDecision::Reject(RejectReason::WrongFamily);
    }
    if f.is_revoked() {
        return RefreshDecision::Reject(RejectReason::Revoked);
    }
    if f.expired(now) {
        return RefreshDecision::Reject(RejectReason::Expired);
    }
    let (s, v) = (claims.seq, claims.variant);

    if s == f.seq && v == f.variant {
        let mut n = f.touched(now);
        let Some(seq) = f.seq.checked_add(1) else {
            return RefreshDecision::Reject(RejectReason::Expired);
        };
        n.seq = seq;
        n.variant = 0;
        n.prev_variant = f.variant;
        n.rotated_at = now;
        return RefreshDecision::Rotated(n);
    }

    let in_window = !now.reached(f.rotated_at.plus_secs(WINDOW_SECS));
    if f.seq > 1 && s == f.seq - 1 && v == f.prev_variant && in_window {
        let Some(variant) = f.variant.checked_add(1) else {
            return RefreshDecision::Revoke(
                f.revoked(RevokeReason::DeadVariant, now),
                RevokeReason::DeadVariant,
            );
        };
        let mut n = f.touched(now);
        n.variant = variant;
        return RefreshDecision::Replayed(n);
    }

    let reason = if s == f.seq {
        RevokeReason::DeadVariant
    } else {
        RevokeReason::RefreshReuse
    };
    RefreshDecision::Revoke(f.revoked(reason, now), reason)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessError {
    /// Not an access token, or for another family.
    WrongToken,
    Revoked,
    Expired,
    /// A variant or sequence that is no longer current.
    Superseded,
}

/// Validate an access token (already MAC-verified) against the family.
pub fn check_access(f: &Family, claims: &Claims, now: UnixMillis) -> Result<(), AccessError> {
    if claims.kind != Kind::Access || claims.family != f.id {
        return Err(AccessError::WrongToken);
    }
    if f.is_revoked() {
        return Err(AccessError::Revoked);
    }
    let Some(exp) = claims.exp else {
        return Err(AccessError::WrongToken);
    };
    if now.reached(exp) || f.expired(now) {
        return Err(AccessError::Expired);
    }
    let current = claims.seq == f.seq && claims.variant == f.variant;
    // The previous sequence's access token keeps working until `exp` (in-flight
    // calls during a rotation), but only its rotated-away variant.
    let previous = f.seq > 1 && claims.seq == f.seq - 1 && claims.variant == f.prev_variant;
    if current || previous {
        Ok(())
    } else {
        Err(AccessError::Superseded)
    }
}

#[derive(Debug)]
pub struct TokenPair {
    pub access_token: DownstreamToken,
    pub refresh_token: DownstreamToken,
    pub expires_in: u64,
}

/// Mint the pair for the family's current `(seq, variant)`.
#[must_use]
pub fn issue_pair(keys: &TokenKeys, f: &Family, now: UnixMillis) -> TokenPair {
    let base = |kind, exp| Claims {
        kind,
        kid: String::new(),
        family: f.id.clone(),
        seq: f.seq,
        variant: f.variant,
        exp,
    };
    TokenPair {
        access_token: keys.mint(base(Kind::Access, Some(now.plus_secs(ACCESS_TTL_SECS)))),
        refresh_token: keys.mint(base(Kind::Refresh, None)),
        expires_in: ACCESS_TTL_SECS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::TestRng;
    use proptest::prelude::*;

    fn keys() -> TokenKeys {
        TokenKeys::new("k1", vec![("k1".into(), vec![1; 32])]).unwrap()
    }

    fn fam(now: u64) -> Family {
        Family::create(
            FamilyId::generate(&TestRng::seeded(1)),
            "client",
            "work",
            1,
            None,
            UnixMillis(now),
        )
    }

    fn rt(f: &Family, seq: u64, variant: u32) -> Claims {
        Claims {
            kind: Kind::Refresh,
            kid: "k1".into(),
            family: f.id.clone(),
            seq,
            variant,
            exp: None,
        }
    }

    fn at(secs: u64) -> UnixMillis {
        UnixMillis(secs * 1000)
    }

    #[test]
    fn rotation_and_pair() {
        let f = fam(0);
        let RefreshDecision::Rotated(n) = refresh(&f, &rt(&f, 1, 0), at(10)) else {
            panic!()
        };
        assert_eq!((n.seq, n.variant, n.prev_variant), (2, 0, 0));
        let pair = issue_pair(&keys(), &n, at(10));
        let c = keys().verify(&pair.refresh_token).unwrap();
        assert_eq!((c.seq, c.variant), (2, 0));
        let a = keys().verify(&pair.access_token).unwrap();
        assert_eq!(check_access(&n, &a, at(11)), Ok(()));
    }

    #[test]
    fn lost_response_is_recovered_repeatedly() {
        // Client sends S1, response lost; retries S1 three times in the window.
        let f0 = fam(0);
        let RefreshDecision::Rotated(f1) = refresh(&f0, &rt(&f0, 1, 0), at(10)) else {
            panic!()
        };
        let RefreshDecision::Replayed(f2) = refresh(&f1, &rt(&f0, 1, 0), at(40)) else {
            panic!()
        };
        assert_eq!((f2.seq, f2.variant), (2, 1));
        let RefreshDecision::Replayed(f3) = refresh(&f2, &rt(&f0, 1, 0), at(300)) else {
            panic!()
        };
        assert_eq!((f3.seq, f3.variant), (2, 2));
        // The pair from the last replay rotates normally.
        let RefreshDecision::Rotated(f4) = refresh(&f3, &rt(&f3, 2, 2), at(310)) else {
            panic!()
        };
        assert_eq!((f4.seq, f4.variant, f4.prev_variant), (3, 0, 2));
    }

    #[test]
    fn thief_then_client_is_caught_at_the_next_refresh() {
        let f0 = fam(0);
        // Thief rotates with the stolen S1 and holds (2,0).
        let RefreshDecision::Rotated(f1) = refresh(&f0, &rt(&f0, 1, 0), at(10)) else {
            panic!()
        };
        // Real client replays S1 in the window and gets (2,1); the thief's (2,0) is dead.
        let RefreshDecision::Replayed(f2) = refresh(&f1, &rt(&f0, 1, 0), at(20)) else {
            panic!()
        };
        match refresh(&f2, &rt(&f0, 2, 0), at(30)) {
            RefreshDecision::Revoke(r, RevokeReason::DeadVariant) => assert!(r.is_revoked()),
            other => panic!("expected revoke, got {other:?}"),
        }
        // The thief's access token for (2,0) already stopped working at the replay.
        let thief_access = Claims {
            kind: Kind::Access,
            kid: "k1".into(),
            family: f0.id.clone(),
            seq: 2,
            variant: 0,
            exp: Some(at(3600)),
        };
        assert_eq!(
            check_access(&f2, &thief_access, at(21)),
            Err(AccessError::Superseded)
        );
    }

    #[test]
    fn client_then_thief_is_caught_when_the_client_next_refreshes() {
        let f0 = fam(0);
        let RefreshDecision::Rotated(f1) = refresh(&f0, &rt(&f0, 1, 0), at(10)) else {
            panic!()
        };
        // Thief replays S1 after the client already rotated: gets (2,1); client's (2,0) dies.
        let RefreshDecision::Replayed(f2) = refresh(&f1, &rt(&f0, 1, 0), at(20)) else {
            panic!()
        };
        assert!(matches!(
            refresh(&f2, &rt(&f0, 2, 0), at(30)),
            RefreshDecision::Revoke(..)
        ));
    }

    #[test]
    fn replay_after_successor_was_used_revokes() {
        let f0 = fam(0);
        let RefreshDecision::Rotated(f1) = refresh(&f0, &rt(&f0, 1, 0), at(10)) else {
            panic!()
        };
        let RefreshDecision::Rotated(f2) = refresh(&f1, &rt(&f1, 2, 0), at(20)) else {
            panic!()
        };
        // Now S1 is two behind.
        match refresh(&f2, &rt(&f0, 1, 0), at(30)) {
            RefreshDecision::Revoke(r, RevokeReason::RefreshReuse) => assert!(r.is_revoked()),
            other => panic!("{other:?}"),
        }
        // S2 itself is the previous token of f2: a replay inside the window is allowed.
        assert!(matches!(
            refresh(&f2, &rt(&f1, 2, 0), at(30)),
            RefreshDecision::Replayed(_)
        ));
    }

    #[test]
    fn window_boundary_is_inclusive_and_never_extends() {
        let f0 = fam(0);
        let RefreshDecision::Rotated(f1) = refresh(&f0, &rt(&f0, 1, 0), at(100)) else {
            panic!()
        };
        assert!(matches!(
            refresh(&f1, &rt(&f0, 1, 0), at(100 + WINDOW_SECS - 1)),
            RefreshDecision::Replayed(_)
        ));
        assert!(matches!(
            refresh(&f1, &rt(&f0, 1, 0), at(100 + WINDOW_SECS)),
            RefreshDecision::Revoke(..)
        ));
        // A replay does not move rotated_at.
        let RefreshDecision::Replayed(f2) = refresh(&f1, &rt(&f0, 1, 0), at(100 + WINDOW_SECS - 1))
        else {
            panic!()
        };
        assert_eq!(f2.rotated_at, f1.rotated_at);
    }

    #[test]
    fn first_token_has_no_window() {
        let f = fam(0);
        assert!(matches!(
            refresh(&f, &rt(&f, 0, 0), at(1)),
            RefreshDecision::Revoke(..)
        ));
    }

    #[test]
    fn revoked_and_expired_families_never_revive() {
        let f0 = fam(0);
        let r = f0.revoked(RevokeReason::AdminRevoked, at(5));
        assert_eq!(
            refresh(&r, &rt(&f0, 1, 0), at(6)),
            RefreshDecision::Reject(RejectReason::Revoked)
        );
        let RefreshDecision::Rotated(f1) = refresh(&f0, &rt(&f0, 1, 0), at(10)) else {
            panic!()
        };
        let rr = f1.revoked(RevokeReason::ClientRevoked, at(11));
        assert_eq!(
            refresh(&rr, &rt(&f0, 1, 0), at(12)),
            RefreshDecision::Reject(RejectReason::Revoked)
        );
        // Idle expiry.
        assert_eq!(
            refresh(&f1, &rt(&f1, 2, 0), at(10 + IDLE_SECS)),
            RefreshDecision::Reject(RejectReason::Expired)
        );
        assert!(matches!(
            refresh(&f1, &rt(&f1, 2, 0), at(10 + IDLE_SECS - 1)),
            RefreshDecision::Rotated(_)
        ));
        // Absolute expiry, even when active.
        let mut f = f1.clone();
        f.last_used_at = at(ABSOLUTE_SECS - 1);
        assert_eq!(
            refresh(&f, &rt(&f, 2, 0), at(ABSOLUTE_SECS)),
            RefreshDecision::Reject(RejectReason::Expired)
        );
        // First revocation reason wins.
        assert_eq!(r.revoked(RevokeReason::CodeReuse, at(9)).status, r.status);
    }

    #[test]
    fn other_family_and_wrong_kind_rejected() {
        let f = fam(0);
        let mut other = rt(&f, 1, 0);
        other.family = FamilyId::generate(&TestRng::seeded(99));
        assert_eq!(
            refresh(&f, &other, at(1)),
            RefreshDecision::Reject(RejectReason::WrongFamily)
        );
        let mut acc = rt(&f, 1, 0);
        acc.kind = Kind::Access;
        assert_eq!(
            refresh(&f, &acc, at(1)),
            RefreshDecision::Reject(RejectReason::WrongFamily)
        );
    }

    #[test]
    fn access_token_rules() {
        let f0 = fam(0);
        let acc = |seq, variant, exp| Claims {
            kind: Kind::Access,
            kid: "k1".into(),
            family: f0.id.clone(),
            seq,
            variant,
            exp: Some(at(exp)),
        };
        assert_eq!(check_access(&f0, &acc(1, 0, 3600), at(10)), Ok(()));
        assert_eq!(
            check_access(&f0, &acc(1, 0, 3600), at(3600)),
            Err(AccessError::Expired)
        );
        assert_eq!(
            check_access(&f0, &acc(2, 0, 3600), at(10)),
            Err(AccessError::Superseded)
        );
        let RefreshDecision::Rotated(f1) = refresh(&f0, &rt(&f0, 1, 0), at(10)) else {
            panic!()
        };
        // In-flight access token of the previous sequence still works until exp.
        assert_eq!(check_access(&f1, &acc(1, 0, 3600), at(11)), Ok(()));
        assert_eq!(
            check_access(&f1, &acc(1, 1, 3600), at(11)),
            Err(AccessError::Superseded)
        );
        let revoked = f1.revoked(RevokeReason::AdminRevoked, at(12));
        assert_eq!(
            check_access(&revoked, &acc(2, 0, 3600), at(13)),
            Err(AccessError::Revoked)
        );
        let r = Claims {
            kind: Kind::Refresh,
            kid: "k1".into(),
            family: f0.id.clone(),
            seq: 1,
            variant: 0,
            exp: None,
        };
        assert_eq!(check_access(&f0, &r, at(1)), Err(AccessError::WrongToken));
    }

    // ---- model-based property test -------------------------------------------------

    #[derive(Debug, Clone)]
    enum Step {
        /// The real client presents the freshest pair it received.
        ClientRefresh {
            deliver: bool,
        },
        /// The client retries its last known good refresh token.
        ClientRetryOld,
        /// A thief presents a token captured at an earlier point (index into history).
        ThiefReplay(usize),
        Wait(u64),
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            any::<bool>().prop_map(|deliver| Step::ClientRefresh { deliver }),
            Just(Step::ClientRetryOld),
            (0usize..16).prop_map(Step::ThiefReplay),
            (0u64..4000).prop_map(Step::Wait),
        ]
    }

    proptest! {
        /// Invariants over random interleavings:
        /// - at most one refresh token is current (accepted for normal rotation) at any time;
        /// - once revoked, nothing is ever accepted again;
        /// - a token whose (seq, variant) was superseded by two rotations never works;
        /// - after any accepted decision the pair issued verifies and matches the new state.
        #[test]
        fn family_invariants(steps in proptest::collection::vec(step(), 1..40)) {
            let keys = keys();
            let mut f = fam(0);
            let mut now = 0u64;
            let mut history: Vec<Claims> = vec![rt(&f, 1, 0)];
            let mut client_has = rt(&f, 1, 0);
            let mut revoked = false;

            for s in steps {
                let (presented, deliver) = match s {
                    Step::Wait(w) => { now += w; continue; }
                    Step::ClientRefresh { deliver } => (client_has.clone(), deliver),
                    Step::ClientRetryOld => (client_has.clone(), true),
                    Step::ThiefReplay(i) => (history[i % history.len()].clone(), false),
                };
                let d = refresh(&f, &presented, at(now));
                match d {
                    RefreshDecision::Rotated(n) | RefreshDecision::Replayed(n) => {
                        prop_assert!(!revoked, "accepted after revocation");
                        prop_assert!(!n.is_revoked());
                        let pair = issue_pair(&keys, &n, at(now));
                        let c = keys.verify(&pair.refresh_token).unwrap();
                        prop_assert_eq!((c.seq, c.variant), (n.seq, n.variant));
                        // A token two rotations older than the new state can never be accepted.
                        prop_assert!(presented.seq + 1 >= n.seq);
                        history.push(c.clone());
                        if deliver { client_has = c; }
                        f = n;
                    }
                    RefreshDecision::Revoke(n, _) => {
                        prop_assert!(n.is_revoked());
                        revoked = true;
                        f = n;
                    }
                    RefreshDecision::Reject(_) => {
                        prop_assert!(revoked || f.is_revoked() || now >= IDLE_SECS);
                    }
                }
                if revoked {
                    prop_assert!(f.is_revoked());
                    prop_assert!(matches!(refresh(&f, &presented, at(now)), RefreshDecision::Reject(RejectReason::Revoked)));
                }
            }
        }
    }

    // ---- review additions ------------------------------------------------------------

    #[test]
    fn a_dead_variant_of_the_previous_sequence_revokes() {
        // (2,0) -> replays (2,1), (2,2) -> rotate to (3,0). Window rule: only the
        // variant that was current when (3,0) was issued may replay.
        let f0 = fam(0);
        let RefreshDecision::Rotated(f1) = refresh(&f0, &rt(&f0, 1, 0), at(10)) else {
            panic!()
        };
        let RefreshDecision::Replayed(f2) = refresh(&f1, &rt(&f0, 1, 0), at(20)) else {
            panic!()
        };
        let RefreshDecision::Replayed(f3) = refresh(&f2, &rt(&f0, 1, 0), at(30)) else {
            panic!()
        };
        let RefreshDecision::Rotated(f4) = refresh(&f3, &rt(&f3, 2, 2), at(40)) else {
            panic!()
        };
        assert_eq!((f4.seq, f4.prev_variant), (3, 2));
        // (2,2) may still replay; (2,1) and (2,0) are dead.
        assert!(matches!(
            refresh(&f4, &rt(&f3, 2, 2), at(50)),
            RefreshDecision::Replayed(_)
        ));
        for dead in [0u32, 1] {
            match refresh(&f4, &rt(&f3, 2, dead), at(50)) {
                RefreshDecision::Revoke(r, RevokeReason::RefreshReuse) => assert!(r.is_revoked()),
                other => panic!("(2,{dead}) must revoke, got {other:?}"),
            }
        }
    }

    #[test]
    fn access_tokens_stop_at_idle_and_absolute_expiry() {
        let f = fam(0);
        let a = |exp| Claims {
            kind: Kind::Access,
            kid: "k1".into(),
            family: f.id.clone(),
            seq: 1,
            variant: 0,
            exp: Some(at(exp)),
        };
        let far = ABSOLUTE_SECS + 10_000;
        assert_eq!(check_access(&f, &a(far), at(IDLE_SECS - 1)), Ok(()));
        assert_eq!(
            check_access(&f, &a(far), at(IDLE_SECS)),
            Err(AccessError::Expired)
        );
        // Use keeps the idle clock moving but never the absolute one.
        let used = f.touched(at(IDLE_SECS - 1));
        assert_eq!(check_access(&used, &a(far), at(IDLE_SECS + 5)), Ok(()));
        let used = f.touched(at(ABSOLUTE_SECS - 1));
        assert_eq!(
            check_access(&used, &a(far), at(ABSOLUTE_SECS)),
            Err(AccessError::Expired)
        );
        // Refresh obeys the same deadlines.
        assert!(matches!(
            refresh(&f, &rt(&f, 1, 0), at(IDLE_SECS)),
            RefreshDecision::Reject(RejectReason::Expired)
        ));
    }

    #[test]
    fn variant_counter_overflow_revokes_instead_of_wrapping() {
        let f0 = fam(0);
        let RefreshDecision::Rotated(mut f1) = refresh(&f0, &rt(&f0, 1, 0), at(10)) else {
            panic!()
        };
        f1.variant = u32::MAX;
        assert!(matches!(
            refresh(&f1, &rt(&f0, 1, 0), at(20)),
            RefreshDecision::Revoke(..)
        ));
    }

    /// An independent statement of DD1 rules 1 to 4, used as the oracle.
    struct Model {
        seq: u64,
        variant: u32,
        prev_variant: u32,
        rotated_at: u64,
        created_at: u64,
        last_used: u64,
        revoked: bool,
    }

    #[derive(Debug, PartialEq)]
    enum Kindo {
        Rotated,
        Replayed,
        Revoke,
        Reject,
    }

    impl Model {
        fn decide(&mut self, s: u64, v: u32, now: u64) -> Kindo {
            if self.revoked {
                return Kindo::Reject;
            }
            if now >= self.created_at + ABSOLUTE_SECS || now >= self.last_used + IDLE_SECS {
                return Kindo::Reject;
            }
            if (s, v) == (self.seq, self.variant) {
                self.prev_variant = self.variant;
                self.seq += 1;
                self.variant = 0;
                self.rotated_at = now;
                self.last_used = self.last_used.max(now);
                return Kindo::Rotated;
            }
            if self.seq > 1
                && s == self.seq - 1
                && v == self.prev_variant
                && now < self.rotated_at + WINDOW_SECS
            {
                self.variant += 1;
                self.last_used = self.last_used.max(now);
                return Kindo::Replayed;
            }
            self.revoked = true;
            Kindo::Revoke
        }
    }

    proptest! {
        /// The implementation agrees with the model on every decision, over
        /// waits long enough to reach idle and absolute expiry, and over
        /// presented tokens drawn from near the current state.
        #[test]
        fn matches_the_reference_model(
            ops in proptest::collection::vec((0u64..4, 0u32..4, prop_oneof![0u64..120, 3000u64..4000, 86_400u64..2_000_000]), 1..60)
        ) {
            let mut f = fam(0);
            let mut m = Model { seq: 1, variant: 0, prev_variant: 0, rotated_at: 0, created_at: 0, last_used: 0, revoked: false };
            let mut now = 0u64;
            for (ds, v, wait) in ops {
                now += wait;
                // Present something at or just behind the current sequence.
                let s = m.seq.saturating_sub(ds).max(1);
                let want = m.decide(s, v, now);
                let got = match refresh(&f, &rt(&f, s, v), at(now)) {
                    RefreshDecision::Rotated(n) => { f = n; Kindo::Rotated }
                    RefreshDecision::Replayed(n) => { f = n; Kindo::Replayed }
                    RefreshDecision::Revoke(n, _) => { f = n; Kindo::Revoke }
                    RefreshDecision::Reject(_) => Kindo::Reject,
                };
                prop_assert_eq!(got, want, "s={} v={} now={}", s, v, now);
                prop_assert_eq!((f.seq, f.variant), (m.seq, m.variant));
            }
        }
    }
}
