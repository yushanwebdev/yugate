//! Envelope encryption format with key versioning (threat T15, control C30).
//!
//! The core owns the format and the rules; the adapter implements [`Aead`]
//! with AES-256-GCM (RustCrypto in the Worker, see decisions DD7: the core's
//! `Aead` is synchronous and Web Crypto is async). The associated data binds a ciphertext to its record id,
//! connection id, purpose and key id, so a ciphertext moved to another row,
//! connection or purpose, or relabelled with another key id, fails to open.
//!
//! Wire form: `enc:v1:<kid>:<nonce>:<ciphertext>` with base64url parts.
//! Rotation order (C30): add the new key, deploy, switch the active key,
//! re-encrypt every connection's records ([`needs_rotation`]), then remove the
//! old key.

use crate::{b64, rng::Rng};

pub const NONCE_LEN: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AeadError;

/// AES-256-GCM (or any AEAD with a 96-bit nonce) keyed by key id.
pub trait Aead {
    fn seal(
        &self,
        key_id: &str,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, AeadError>;
    fn open(
        &self,
        key_id: &str,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, AeadError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeError {
    /// Not a `enc:v1:` envelope.
    Malformed,
    /// Unknown key id, wrong AAD, or tampered ciphertext.
    Open,
    BadKeyId,
}

fn valid_kid(s: &str) -> bool {
    (1..=16).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Length-prefixed so `("ab","c")` and `("a","bc")` differ.
#[must_use]
pub fn aad(record_id: &str, connection_id: &str, purpose: &str, key_id: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for part in [record_id, connection_id, purpose, key_id] {
        out.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(part.as_bytes());
    }
    out
}

pub struct Sealer<'a, A: Aead, R: Rng> {
    pub aead: &'a A,
    pub rng: &'a R,
    /// The key new records are written with.
    pub active_key: &'a str,
}

impl<A: Aead, R: Rng> Sealer<'_, A, R> {
    pub fn seal(
        &self,
        record_id: &str,
        connection_id: &str,
        purpose: &str,
        plaintext: &[u8],
    ) -> Result<String, EnvelopeError> {
        if !valid_kid(self.active_key) {
            return Err(EnvelopeError::BadKeyId);
        }
        let nonce = self.rng.bytes::<NONCE_LEN>();
        let ct = self
            .aead
            .seal(
                self.active_key,
                &nonce,
                &aad(record_id, connection_id, purpose, self.active_key),
                plaintext,
            )
            .map_err(|_| EnvelopeError::Open)?;
        Ok(format!(
            "enc:v1:{}:{}:{}",
            self.active_key,
            b64::encode(&nonce),
            b64::encode(&ct)
        ))
    }

    pub fn open(
        &self,
        record_id: &str,
        connection_id: &str,
        purpose: &str,
        envelope: &str,
    ) -> Result<Vec<u8>, EnvelopeError> {
        let (kid, nonce, ct) = parse(envelope)?;
        self.aead
            .open(
                kid,
                &nonce,
                &aad(record_id, connection_id, purpose, kid),
                &ct,
            )
            .map_err(|_| EnvelopeError::Open)
    }
}

fn parse(envelope: &str) -> Result<(&str, [u8; NONCE_LEN], Vec<u8>), EnvelopeError> {
    let rest = envelope
        .strip_prefix("enc:v1:")
        .ok_or(EnvelopeError::Malformed)?;
    let mut it = rest.split(':');
    let (Some(kid), Some(nonce), Some(ct), None) = (it.next(), it.next(), it.next(), it.next())
    else {
        return Err(EnvelopeError::Malformed);
    };
    if !valid_kid(kid) {
        return Err(EnvelopeError::Malformed);
    }
    let nonce: [u8; NONCE_LEN] = b64::decode(nonce)
        .ok_or(EnvelopeError::Malformed)?
        .try_into()
        .map_err(|_| EnvelopeError::Malformed)?;
    let ct = b64::decode(ct).ok_or(EnvelopeError::Malformed)?;
    if ct.len() < 16 {
        return Err(EnvelopeError::Malformed);
    }
    Ok((kid, nonce, ct))
}

/// The key id an envelope was sealed with.
#[must_use]
pub fn key_id_of(envelope: &str) -> Option<&str> {
    parse(envelope).ok().map(|(k, _, _)| k)
}

/// True when a record should be re-encrypted under `active`.
#[must_use]
pub fn needs_rotation(envelope: &str, active: &str) -> bool {
    key_id_of(envelope).is_none_or(|k| k != active)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::TestRng;
    use aes_gcm::{
        Aes256Gcm, KeyInit,
        aead::{Aead as _, Payload},
    };
    use proptest::prelude::*;
    use std::collections::{BTreeMap, HashSet};

    struct TestAead(BTreeMap<String, Aes256Gcm>);

    impl TestAead {
        fn new(keys: &[(&str, u8)]) -> Self {
            Self(
                keys.iter()
                    .map(|(id, b)| ((*id).to_owned(), Aes256Gcm::new(&[*b; 32].into())))
                    .collect(),
            )
        }
    }

    impl Aead for TestAead {
        fn seal(&self, k: &str, n: &[u8; 12], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, AeadError> {
            self.0
                .get(k)
                .ok_or(AeadError)?
                .encrypt(n.into(), Payload { msg: pt, aad })
                .map_err(|_| AeadError)
        }
        fn open(&self, k: &str, n: &[u8; 12], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>, AeadError> {
            self.0
                .get(k)
                .ok_or(AeadError)?
                .decrypt(n.into(), Payload { msg: ct, aad })
                .map_err(|_| AeadError)
        }
    }

    #[test]
    fn round_trip_and_binding() {
        let aead = TestAead::new(&[("v3", 3), ("v4", 4)]);
        let rng = TestRng::seeded(1);
        let s = Sealer {
            aead: &aead,
            rng: &rng,
            active_key: "v3",
        };
        let e = s
            .seal("rec1", "conn1", "refresh_token", b"upstream-secret")
            .unwrap();
        assert!(e.starts_with("enc:v1:v3:") && !e.contains("upstream-secret"));
        assert_eq!(
            s.open("rec1", "conn1", "refresh_token", &e).unwrap(),
            b"upstream-secret"
        );
        // Swapping any bound field fails.
        assert_eq!(
            s.open("rec2", "conn1", "refresh_token", &e),
            Err(EnvelopeError::Open)
        );
        assert_eq!(
            s.open("rec1", "conn2", "refresh_token", &e),
            Err(EnvelopeError::Open)
        );
        assert_eq!(
            s.open("rec1", "conn1", "access_token", &e),
            Err(EnvelopeError::Open)
        );
        // Relabelling the key id fails (AAD and key both differ).
        let relabelled = e.replacen("enc:v1:v3:", "enc:v1:v4:", 1);
        assert_eq!(
            s.open("rec1", "conn1", "refresh_token", &relabelled),
            Err(EnvelopeError::Open)
        );
    }

    #[test]
    fn the_key_id_is_bound_by_the_aad_alone() {
        // Two key ids that hold the SAME key bytes: only the AAD can tell a
        // relabelled envelope from a genuine one.
        let aead = TestAead::new(&[("v3", 9), ("v4", 9)]);
        let rng = TestRng::seeded(2);
        let s = Sealer {
            aead: &aead,
            rng: &rng,
            active_key: "v3",
        };
        let e = s.seal("rec1", "conn1", "refresh_token", b"secret").unwrap();
        let relabelled = e.replacen("enc:v1:v3:", "enc:v1:v4:", 1);
        assert_eq!(
            s.open("rec1", "conn1", "refresh_token", &relabelled),
            Err(EnvelopeError::Open)
        );
        assert!(s.open("rec1", "conn1", "refresh_token", &e).is_ok());
    }

    #[test]
    fn rotation_flow() {
        let aead = TestAead::new(&[("v3", 3), ("v4", 4)]);
        let rng = TestRng::seeded(2);
        let old = Sealer {
            aead: &aead,
            rng: &rng,
            active_key: "v3",
        }
        .seal("r", "c", "p", b"x")
        .unwrap();
        let new = Sealer {
            aead: &aead,
            rng: &rng,
            active_key: "v4",
        };
        // Both keys are loaded during rollout, so the old record still opens.
        assert_eq!(new.open("r", "c", "p", &old).unwrap(), b"x");
        assert!(needs_rotation(&old, "v4"));
        let re = new
            .seal("r", "c", "p", &new.open("r", "c", "p", &old).unwrap())
            .unwrap();
        assert!(!needs_rotation(&re, "v4"));
        // After the old key is removed, only re-encrypted records open.
        let only_new = TestAead::new(&[("v4", 4)]);
        let s = Sealer {
            aead: &only_new,
            rng: &rng,
            active_key: "v4",
        };
        assert_eq!(s.open("r", "c", "p", &old), Err(EnvelopeError::Open));
        assert_eq!(s.open("r", "c", "p", &re).unwrap(), b"x");
        assert!(needs_rotation("garbage", "v4"));
    }

    #[test]
    fn malformed_envelopes() {
        let aead = TestAead::new(&[("v3", 3)]);
        let rng = TestRng::seeded(3);
        let s = Sealer {
            aead: &aead,
            rng: &rng,
            active_key: "v3",
        };
        for bad in [
            "",
            "enc:v2:v3:AA:AA",
            "enc:v1:v3:AA",
            "enc:v1:v3:AA:AA:AA",
            "enc:v1:bad kid:AAAAAAAAAAAAAAAA:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "plain",
        ] {
            assert_eq!(
                s.open("r", "c", "p", bad),
                Err(EnvelopeError::Malformed),
                "{bad}"
            );
        }
        assert_eq!(
            Sealer {
                aead: &aead,
                rng: &rng,
                active_key: "bad.kid"
            }
            .seal("r", "c", "p", b"x"),
            Err(EnvelopeError::BadKeyId)
        );
    }

    #[test]
    fn aad_is_injective_over_field_boundaries() {
        assert_ne!(aad("ab", "c", "p", "k"), aad("a", "bc", "p", "k"));
        assert_ne!(aad("a", "b", "cp", "k"), aad("a", "bc", "p", "k"));
    }

    proptest! {
        #[test]
        fn nonces_do_not_repeat(seed in any::<u64>()) {
            let aead = TestAead::new(&[("v3", 3)]);
            let rng = TestRng::seeded(seed);
            let s = Sealer { aead: &aead, rng: &rng, active_key: "v3" };
            let mut seen = HashSet::new();
            for i in 0..2000 {
                let e = s.seal(&format!("r{i}"), "c", "p", b"x").unwrap();
                let nonce = e.split(':').nth(3).unwrap().to_owned();
                prop_assert!(seen.insert(nonce));
            }
        }

        #[test]
        fn round_trip_any(pt in proptest::collection::vec(any::<u8>(), 0..200), rid in "[a-z0-9]{1,12}", cid in "[a-z0-9]{1,12}", purpose in "[a-z_]{1,12}", seed in any::<u64>()) {
            let aead = TestAead::new(&[("v3", 3)]);
            let rng = TestRng::seeded(seed);
            let s = Sealer { aead: &aead, rng: &rng, active_key: "v3" };
            let e = s.seal(&rid, &cid, &purpose, &pt).unwrap();
            prop_assert_eq!(s.open(&rid, &cid, &purpose, &e).unwrap(), pt);
        }

        #[test]
        fn open_never_panics(s in "\\PC{0,120}") {
            let aead = TestAead::new(&[("v3", 3)]);
            let rng = TestRng::seeded(1);
            let sl = Sealer { aead: &aead, rng: &rng, active_key: "v3" };
            let _ = sl.open("r", "c", "p", &s);
            let _ = key_id_of(&s);
        }
    }
}
