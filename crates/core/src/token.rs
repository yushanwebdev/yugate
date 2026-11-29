//! Credential types (threat T3, controls C10 to C12).
//!
//! A [`DownstreamToken`] is a handle the gateway issued to an AI client. An
//! [`UpstreamToken`] is an access token an upstream authorization server
//! issued to the gateway. They are different types with no conversion, no
//! shared trait and no generic way to read the secret, so code that tries to
//! forward one as the other does not compile (see `tests/ui/`).
//!
//! Neither type implements `Display`, `Serialize` or a revealing `Debug`.

use std::fmt;

use sha2::{Digest, Sha256};

/// SHA-256 of a downstream token. This is the only form stored (C31).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TokenHash(pub [u8; 32]);

impl fmt::Debug for TokenHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "TokenHash({:02x}{:02x}{:02x}{:02x}…)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

/// A token presented by, or about to be issued to, a downstream AI client.
pub struct DownstreamToken(String);

impl DownstreamToken {
    /// Wrap a bearer value taken from a client's `Authorization` header or
    /// token request.
    #[must_use]
    pub fn from_presented(raw: String) -> Self {
        Self(raw)
    }

    /// Wrap freshly generated randomness the adapter produced for issuance.
    #[must_use]
    pub fn from_issued(raw: String) -> Self {
        Self(raw)
    }

    /// The raw value, for the crate's own verification code only.
    #[must_use]
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn hash(&self) -> TokenHash {
        TokenHash(Sha256::digest(self.0.as_bytes()).into())
    }

    /// The value to put in a token response body. Consumes the token so it
    /// cannot be kept around after issuance.
    #[must_use]
    pub fn into_response_value(self) -> String {
        self.0
    }
}

impl fmt::Debug for DownstreamToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DownstreamToken(<redacted>)")
    }
}

/// An access token the gateway holds for one upstream connection.
pub struct UpstreamToken(String);

impl UpstreamToken {
    /// Wrap a value decrypted from the connection's Durable Object.
    #[must_use]
    pub fn from_connection_store(raw: String) -> Self {
        Self(raw)
    }

    /// The `Authorization` header value for a request to the connection's
    /// pinned resource origin. The adapter's fetch wrapper is the only caller.
    #[must_use]
    pub fn authorization_header(&self) -> String {
        format!("Bearer {}", self.0)
    }
}

impl fmt::Debug for UpstreamToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UpstreamToken(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_reveals() {
        let d = DownstreamToken::from_presented("canary-downstream-7f3a".into());
        let u = UpstreamToken::from_connection_store("canary-upstream-91bc".into());
        assert!(!format!("{d:?}").contains("canary"));
        assert!(!format!("{u:?}").contains("canary"));
        assert!(!format!("{:?}", d.hash()).contains("canary"));
    }

    #[test]
    fn hash_is_sha256() {
        let d = DownstreamToken::from_presented("abc".into());
        assert_eq!(
            d.hash().0[..4],
            [0xba, 0x78, 0x16, 0xbf],
            "sha256(\"abc\") starts ba7816bf"
        );
    }
}
