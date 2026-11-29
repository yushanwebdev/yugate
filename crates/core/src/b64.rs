//! Base64url without padding, the only encoding used for tokens and PKCE.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Strict decode: rejects padding, whitespace and non-canonical trailing bits.
#[must_use]
pub fn decode(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn round_trip(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            prop_assert_eq!(decode(&encode(&bytes)), Some(bytes));
        }

        #[test]
        fn decode_never_panics(s in "\\PC{0,80}") {
            let _ = decode(&s);
        }
    }

    #[test]
    fn rejects_padding() {
        assert_eq!(decode("YQ=="), None);
        assert_eq!(decode("YQ"), Some(b"a".to_vec()));
    }
}
