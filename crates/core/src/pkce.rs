//! PKCE (RFC 7636), S256 only (threat T9, control C24).

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::b64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkceError {
    /// `code_challenge_method` absent.
    MissingMethod,
    /// Anything but `S256` (including `plain`).
    UnsupportedMethod,
    /// Challenge missing, wrong length or outside the unreserved alphabet.
    BadChallenge,
    /// Verifier wrong length or outside the unreserved alphabet.
    BadVerifier,
}

fn unreserved(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// A verifier is 43 to 128 unreserved characters (RFC 7636 §4.1).
pub fn validate_verifier(v: &str) -> Result<(), PkceError> {
    if (43..=128).contains(&v.len()) && unreserved(v) {
        Ok(())
    } else {
        Err(PkceError::BadVerifier)
    }
}

/// An S256 challenge is the base64url of a SHA-256 digest: 43 characters. The
/// design accepts 43 to 128 (C24); anything else is refused at `/authorize`.
pub fn validate_challenge(c: &str) -> Result<(), PkceError> {
    if (43..=128).contains(&c.len()) && unreserved(c) {
        Ok(())
    } else {
        Err(PkceError::BadChallenge)
    }
}

/// Only `S256` is accepted, and the parameter must be present.
pub fn require_s256(method: Option<&str>) -> Result<(), PkceError> {
    match method {
        None => Err(PkceError::MissingMethod),
        Some("S256") => Ok(()),
        Some(_) => Err(PkceError::UnsupportedMethod),
    }
}

#[must_use]
pub fn challenge_for(verifier: &str) -> String {
    b64::encode(&Sha256::digest(verifier.as_bytes()))
}

/// Constant-time check that `verifier` produces `challenge`.
#[must_use]
pub fn verify(verifier: &str, challenge: &str) -> bool {
    if validate_verifier(verifier).is_err() {
        return false;
    }
    challenge_for(verifier)
        .as_bytes()
        .ct_eq(challenge.as_bytes())
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    // RFC 7636 Appendix B.
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    #[test]
    fn rfc_vector() {
        assert_eq!(challenge_for(VERIFIER), CHALLENGE);
        assert!(verify(VERIFIER, CHALLENGE));
        assert!(!verify(
            VERIFIER,
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN"
        ));
    }

    #[test]
    fn method_rules() {
        assert_eq!(require_s256(None), Err(PkceError::MissingMethod));
        assert_eq!(
            require_s256(Some("plain")),
            Err(PkceError::UnsupportedMethod)
        );
        assert_eq!(
            require_s256(Some("s256")),
            Err(PkceError::UnsupportedMethod)
        );
        assert_eq!(require_s256(Some("S256")), Ok(()));
    }

    #[test]
    fn length_bounds() {
        assert!(validate_verifier(&"a".repeat(42)).is_err());
        assert!(validate_verifier(&"a".repeat(43)).is_ok());
        assert!(validate_verifier(&"a".repeat(128)).is_ok());
        assert!(validate_verifier(&"a".repeat(129)).is_err());
        assert!(validate_challenge(&"a".repeat(42)).is_err());
        assert!(validate_challenge(&"a".repeat(129)).is_err());
        assert!(validate_verifier(&format!("{}+", "a".repeat(43))).is_err());
        assert!(validate_challenge("").is_err());
    }

    #[test]
    fn verify_enforces_the_verifier_grammar_itself() {
        // A too-short verifier whose own hash is the presented challenge must not pass.
        let short = "a".repeat(42);
        assert!(!verify(&short, &challenge_for(&short)));
        let long = "a".repeat(129);
        assert!(!verify(&long, &challenge_for(&long)));
        let bad_char = format!("{}+", "a".repeat(43));
        assert!(!verify(&bad_char, &challenge_for(&bad_char)));
        let ok = "a".repeat(43);
        assert!(verify(&ok, &challenge_for(&ok)));
    }

    proptest! {
        #[test]
        fn round_trip(v in "[A-Za-z0-9._~-]{43,128}") {
            let c = challenge_for(&v);
            prop_assert!(validate_challenge(&c).is_ok());
            prop_assert!(verify(&v, &c));
        }

        #[test]
        fn wrong_verifier_fails(v1 in "[A-Za-z0-9._~-]{43,128}", v2 in "[A-Za-z0-9._~-]{43,128}") {
            prop_assume!(v1 != v2);
            prop_assert!(!verify(&v2, &challenge_for(&v1)));
        }

        #[test]
        fn never_panics(v in "\\PC{0,200}", c in "\\PC{0,200}") {
            let _ = verify(&v, &c);
            let _ = validate_challenge(&c);
        }
    }
}
