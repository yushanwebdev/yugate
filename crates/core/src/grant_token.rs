//! Derived downstream tokens (threat T5, controls C16 to C19 and C31; see
//! `docs/decisions.md` DD1).
//!
//! Tokens are not stored. A token is
//! `kind.kid.family.seq.variant.exp.mac` where
//! `mac = HMAC-SHA256(K_family, length-prefixed(label, kid, family, seq, variant, exp))`
//! and `K_family = HMAC-SHA256(master[kid], "yugate/family/v1" || family)`.
//! A token is valid only if its MAC verifies **and** its `(seq, variant)`
//! matches the family's current state ([`crate::family`]), so the master key
//! alone does not mint a usable token.
//!
//! `kind` is `r` (refresh) or `a` (access). Refresh tokens carry `exp = 0`.

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::{b64, clock::UnixMillis, rng::Rng, token::DownstreamToken};

type HmacSha256 = Hmac<Sha256>;

const MAX_TOKEN_LEN: usize = 256;

/// A random 128-bit family id, base64url (22 characters).
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct FamilyId(String);

impl FamilyId {
    #[must_use]
    pub fn generate(rng: &impl Rng) -> Self {
        Self(b64::encode(&rng.bytes::<16>()))
    }

    /// Accepts exactly the canonical encoding of 16 bytes.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let bytes = b64::decode(s)?;
        (bytes.len() == 16 && b64::encode(&bytes) == s).then(|| Self(s.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Refresh,
    Access,
}

impl Kind {
    fn letter(self) -> &'static str {
        match self {
            Kind::Refresh => "r",
            Kind::Access => "a",
        }
    }
    fn label(self) -> &'static [u8] {
        match self {
            Kind::Refresh => b"yugate/token/v1/refresh",
            Kind::Access => b"yugate/token/v1/access",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    pub kind: Kind,
    pub kid: String,
    pub family: FamilyId,
    pub seq: u64,
    pub variant: u32,
    /// Access-token expiry; `None` for refresh tokens.
    pub exp: Option<UnixMillis>,
}

/// The master keys by id. Tokens are signed with `active`; any listed key
/// verifies (a retired key stays listed for 65 minutes, DD1).
#[derive(Clone)]
pub struct TokenKeys {
    active: String,
    keys: Vec<(String, Vec<u8>)>,
}

impl std::fmt::Debug for TokenKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "TokenKeys(active={}, n={})",
            self.active,
            self.keys.len()
        )
    }
}

fn valid_kid(s: &str) -> bool {
    (1..=8).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

impl TokenKeys {
    /// Keys must be at least 32 bytes; `active` must be among them.
    pub fn new(active: &str, keys: Vec<(String, Vec<u8>)>) -> Option<Self> {
        let ok = valid_kid(active)
            && keys.iter().all(|(k, v)| valid_kid(k) && v.len() >= 32)
            && keys.iter().any(|(k, _)| k == active);
        ok.then(|| Self {
            active: active.to_owned(),
            keys,
        })
    }

    #[must_use]
    pub fn active_kid(&self) -> &str {
        &self.active
    }

    fn master(&self, kid: &str) -> Option<&[u8]> {
        self.keys
            .iter()
            .find(|(k, _)| k == kid)
            .map(|(_, v)| v.as_slice())
    }

    fn family_key(master: &[u8], family: &FamilyId) -> HmacSha256 {
        let mut m = HmacSha256::new_from_slice(master).expect("hmac takes any key length");
        m.update(b"yugate/family/v1");
        m.update(family.as_str().as_bytes());
        let k = m.finalize().into_bytes();
        HmacSha256::new_from_slice(&k).expect("hmac takes any key length")
    }

    fn mac_input(mac: &mut HmacSha256, c: &Claims) {
        // Length-prefixed so no two claim sets share an encoding.
        for field in [
            c.kind.label(),
            c.kid.as_bytes(),
            c.family.as_str().as_bytes(),
            &c.seq.to_be_bytes(),
            &c.variant.to_be_bytes(),
            &c.exp.map_or(0, |e| e.0).to_be_bytes(),
        ] {
            mac.update(&u32::try_from(field.len()).unwrap_or(u32::MAX).to_be_bytes());
            mac.update(field);
        }
    }

    /// Mint a token for `claims`, signed with the active key (`claims.kid` is
    /// overwritten).
    #[must_use]
    pub fn mint(&self, mut claims: Claims) -> DownstreamToken {
        claims.kid.clone_from(&self.active);
        let master = self.master(&self.active).expect("active key is listed");
        let mut mac = Self::family_key(master, &claims.family);
        Self::mac_input(&mut mac, &claims);
        let tag = b64::encode(&mac.finalize().into_bytes());
        DownstreamToken::from_issued(format!(
            "{}.{}.{}.{}.{}.{}.{}",
            claims.kind.letter(),
            claims.kid,
            claims.family.as_str(),
            claims.seq,
            claims.variant,
            claims.exp.map_or(0, |e| e.0),
            tag
        ))
    }

    /// Parse and verify a presented token. `None` for anything malformed,
    /// non-canonical, signed with an unknown key or with a bad MAC. Does not
    /// check expiry or family state.
    #[must_use]
    pub fn verify(&self, token: &DownstreamToken) -> Option<Claims> {
        let raw = token.expose();
        if raw.len() > MAX_TOKEN_LEN {
            return None;
        }
        let parts: Vec<&str> = raw.split('.').collect();
        let [kind, kid, family, seq, variant, exp, tag] = parts[..] else {
            return None;
        };
        let kind = match kind {
            "r" => Kind::Refresh,
            "a" => Kind::Access,
            _ => return None,
        };
        let family = FamilyId::parse(family)?;
        let seq: u64 = canonical_num(seq)?;
        let variant: u32 = canonical_num(variant)?;
        let exp: u64 = canonical_num(exp)?;
        if (kind == Kind::Refresh) != (exp == 0) {
            return None;
        }
        let claims = Claims {
            kind,
            kid: kid.to_owned(),
            family,
            seq,
            variant,
            exp: (exp != 0).then_some(UnixMillis(exp)),
        };
        let master = self.master(kid)?;
        let mut mac = Self::family_key(master, &claims.family);
        Self::mac_input(&mut mac, &claims);
        mac.verify_slice(&b64::decode(tag)?).ok()?;
        Some(claims)
    }
}

/// Decimal digits without sign, padding or leading zeros (so every claim set
/// has exactly one textual form).
fn canonical_num<T: std::str::FromStr + ToString>(s: &str) -> Option<T> {
    let v: T = s.parse().ok()?;
    (v.to_string() == s).then_some(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::TestRng;
    use proptest::prelude::*;

    fn keys() -> TokenKeys {
        TokenKeys::new(
            "k1",
            vec![("k1".into(), vec![7; 32]), ("k0".into(), vec![9; 32])],
        )
        .unwrap()
    }

    fn claims(kind: Kind, seq: u64, variant: u32) -> Claims {
        let rng = TestRng::seeded(42);
        Claims {
            kind,
            kid: "k1".into(),
            family: FamilyId::generate(&rng),
            seq,
            variant,
            exp: (kind == Kind::Access).then_some(UnixMillis(1_700_000_000_000)),
        }
    }

    #[test]
    fn round_trip_and_distinct() {
        let k = keys();
        let r = k.mint(claims(Kind::Refresh, 3, 1));
        assert_eq!(
            k.verify(&DownstreamToken::from_presented(r.expose().to_owned())),
            Some(claims(Kind::Refresh, 3, 1))
        );
        // Same claims, same token (derivation is deterministic).
        assert_eq!(k.mint(claims(Kind::Refresh, 3, 1)).expose(), r.expose());
        // Different variant or seq or kind: different token.
        assert_ne!(k.mint(claims(Kind::Refresh, 3, 2)).expose(), r.expose());
        assert_ne!(k.mint(claims(Kind::Refresh, 4, 1)).expose(), r.expose());
        assert_ne!(k.mint(claims(Kind::Access, 3, 1)).expose(), r.expose());
    }

    #[test]
    fn tampering_and_malformed_are_refused() {
        let k = keys();
        let t = k.mint(claims(Kind::Access, 5, 0)).expose().to_owned();
        let v = |s: &str| k.verify(&DownstreamToken::from_presented(s.to_owned()));
        assert!(v(&t).is_some());
        // Flip each part in turn.
        let parts: Vec<&str> = t.split('.').collect();
        for i in 0..parts.len() {
            let mut p: Vec<String> = parts.iter().map(|s| (*s).to_owned()).collect();
            p[i] = match i {
                0 => "r".into(),
                3 => "6".into(),
                4 => "1".into(),
                5 => "1700000000001".into(),
                _ => format!("{}x", p[i]),
            };
            assert!(v(&p.join(".")).is_none(), "part {i} tampering accepted");
        }
        assert!(v("").is_none());
        assert!(v(&format!("{t}.extra")).is_none());
        assert!(
            v(&t.replace(".5.", ".05.")).is_none(),
            "leading zero is non-canonical"
        );
        assert!(v(&"a".repeat(300)).is_none());
    }

    #[test]
    fn other_family_key_or_master_does_not_verify() {
        let a = keys();
        let b = TokenKeys::new("k1", vec![("k1".into(), vec![8; 32])]).unwrap();
        let t = a.mint(claims(Kind::Refresh, 1, 0));
        assert!(
            b.verify(&DownstreamToken::from_presented(t.expose().to_owned()))
                .is_none()
        );
    }

    #[test]
    fn retired_key_verifies_but_is_not_used_to_sign() {
        let old = TokenKeys::new("k0", vec![("k0".into(), vec![9; 32])]).unwrap();
        let t = old.mint(claims(Kind::Refresh, 2, 0));
        let k = keys(); // active k1, k0 still listed
        let c = k
            .verify(&DownstreamToken::from_presented(t.expose().to_owned()))
            .unwrap();
        assert_eq!(c.kid, "k0");
        assert_eq!(
            k.mint(claims(Kind::Refresh, 2, 0))
                .expose()
                .split('.')
                .nth(1),
            Some("k1")
        );
    }

    #[test]
    fn debug_never_prints_key_material() {
        assert!(!format!("{:?}", keys()).contains('\u{7}'));
        assert_eq!(format!("{:?}", keys()), "TokenKeys(active=k1, n=2)");
    }

    #[test]
    fn key_validation() {
        assert!(TokenKeys::new("k1", vec![("k1".into(), vec![0; 31])]).is_none());
        assert!(TokenKeys::new("k2", vec![("k1".into(), vec![0; 32])]).is_none());
        assert!(TokenKeys::new("bad.kid", vec![("bad.kid".into(), vec![0; 32])]).is_none());
    }

    proptest! {
        #[test]
        fn round_trip_any(seq in any::<u64>(), variant in any::<u32>(), exp in 1u64.., access in any::<bool>(), seed in any::<u64>()) {
            let k = keys();
            let c = Claims {
                kind: if access { Kind::Access } else { Kind::Refresh },
                kid: "k1".into(),
                family: FamilyId::generate(&TestRng::seeded(seed)),
                seq, variant,
                exp: access.then_some(UnixMillis(exp)),
            };
            let t = k.mint(c.clone());
            prop_assert_eq!(k.verify(&DownstreamToken::from_presented(t.expose().to_owned())), Some(c));
        }

        #[test]
        fn random_strings_never_verify(s in "\\PC{0,300}") {
            let k = keys();
            prop_assert!(k.verify(&DownstreamToken::from_presented(s)).is_none());
        }

        #[test]
        fn single_byte_corruption_is_detected(seed in any::<u64>(), idx in 0usize..200, byte in 33u8..126) {
            let k = keys();
            let c = Claims { kind: Kind::Refresh, kid: "k1".into(), family: FamilyId::generate(&TestRng::seeded(seed)), seq: 4, variant: 2, exp: None };
            let t = k.mint(c.clone()).expose().to_owned();
            let i = idx % t.len();
            let mut b = t.clone().into_bytes();
            prop_assume!(b[i] != byte);
            b[i] = byte;
            let s = String::from_utf8(b).unwrap();
            // Either rejected, or (only if the edit left every authenticated claim unchanged) equal claims.
            if let Some(got) = k.verify(&DownstreamToken::from_presented(s)) {
                prop_assert_eq!(got, c);
            }
        }
    }
}
