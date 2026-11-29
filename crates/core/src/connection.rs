//! An upstream connection as the gateway stores it (E13, E14; controls C39,
//! C42). Credentials are not part of this record: tokens and client secrets
//! live sealed in the connection's Durable Object.

use serde::{Deserialize, Serialize};

use crate::{
    b64, naming::Alias, policy::Trust, rng::Rng, upstream_mcp::Era, upstream_oauth::AuthMethod,
    upstream_pin::Pin,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Created; discovery done; the owner has not confirmed the pin.
    Pending,
    /// Pinned; waiting for the owner to authorize (or to re-authorize).
    Unauthorized,
    /// Serving.
    Active,
    /// Turned off by the owner or by drift (C39).
    Suspended,
}

impl Status {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Unauthorized => "unauthorized",
            Self::Active => "active",
            Self::Suspended => "suspended",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pending" => Self::Pending,
            "unauthorized" => Self::Unauthorized,
            "active" => Self::Active,
            "suspended" => Self::Suspended,
            _ => return None,
        })
    }
}

/// How the gateway authenticates to the upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Auth {
    /// The upstream needs no credential.
    None,
    /// OAuth with a client the owner registered by hand.
    Static,
    /// OAuth with a client the gateway registers dynamically (RFC 7591).
    Dcr,
    /// OAuth with the gateway's Client ID Metadata Document as the client id.
    Cimd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EraTag {
    Modern,
    Legacy,
}

impl From<Era> for EraTag {
    fn from(e: Era) -> Self {
        match e {
            Era::Modern => Self::Modern,
            Era::Legacy => Self::Legacy,
        }
    }
}

impl From<EraTag> for Era {
    fn from(e: EraTag) -> Self {
        match e {
            EraTag::Modern => Self::Modern,
            EraTag::Legacy => Self::Legacy,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Connection {
    pub id: String,
    pub alias: String,
    /// The upstream MCP endpoint (the pinned resource for OAuth connections).
    pub url: String,
    pub trust: Trust,
    pub ttl_ms: u64,
    pub status: Status,
    pub auth: Auth,
    pub scopes: Vec<String>,
    pub pin: Option<Pin>,
    pub client_id: Option<String>,
    pub client_method: Option<AuthMethod>,
    pub era: Option<EraTag>,
    /// The refresh token was rejected; the owner must authorize again.
    pub needs_reauth: bool,
    /// The upstream refused our client registration (`invalid_client`), so the next
    /// authorization registers a fresh one instead of reusing it.
    #[serde(default)]
    pub client_rejected: bool,
    /// Set when the issuer is unfamiliar for this resource: confirming needs the
    /// owner to type the issuer's host (T20).
    #[serde(default)]
    pub typed_confirmation: Option<String>,
    /// The connection reaches the owner's private data (mail, notes, files). A profile that
    /// binds one together with an untrusted connection needs a typed confirmation (C3).
    #[serde(default)]
    pub private_source: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionError {
    BadAlias,
}

impl Connection {
    pub fn new(
        rng: &impl Rng,
        alias: &str,
        url: &str,
        trust: Trust,
        ttl_ms: u64,
        auth: Auth,
        scopes: Vec<String>,
    ) -> Result<Self, ConnectionError> {
        Alias::new(alias).map_err(|_| ConnectionError::BadAlias)?;
        Ok(Self {
            id: format!("c-{}", b64::encode(&rng.bytes::<9>())),
            alias: alias.to_owned(),
            url: url.to_owned(),
            trust,
            ttl_ms: ttl_ms.clamp(1_000, 86_400_000),
            status: Status::Pending,
            auth,
            scopes,
            pin: None,
            client_id: None,
            client_method: None,
            era: None,
            needs_reauth: false,
            client_rejected: false,
            typed_confirmation: None,
            private_source: false,
        })
    }

    /// Whether `tools/call` may be forwarded for this connection right now.
    #[must_use]
    pub fn serving(&self) -> bool {
        self.status == Status::Active && !self.needs_reauth
    }

    /// Ids are `c-` and base64url; anything else is not one of ours.
    #[must_use]
    pub fn valid_id(id: &str) -> bool {
        id.strip_prefix("c-").is_some_and(|r| {
            (1..=32).contains(&r.len())
                && r.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::TestRng;

    #[test]
    fn new_connections_start_pending_with_a_valid_id_and_alias() {
        let c = Connection::new(
            &TestRng::seeded(1),
            "notion",
            "https://mcp.notion.com/mcp",
            Trust::Untrusted,
            50,
            Auth::Dcr,
            vec![],
        )
        .unwrap();
        assert!(Connection::valid_id(&c.id), "{}", c.id);
        assert_eq!(
            (c.status, c.ttl_ms, c.serving()),
            (Status::Pending, 1_000, false)
        );
        for bad in [
            "",
            "Notion",
            "no_underscores",
            "1abc",
            "waytoolongaliasname1",
        ] {
            assert_eq!(
                Connection::new(
                    &TestRng::seeded(1),
                    bad,
                    "https://x.example.com",
                    Trust::Trusted,
                    1,
                    Auth::None,
                    vec![]
                )
                .err(),
                Some(ConnectionError::BadAlias),
                "{bad}"
            );
        }
    }

    #[test]
    fn only_active_and_authorized_connections_serve() {
        let mut c = Connection::new(
            &TestRng::seeded(2),
            "g",
            "https://x.example.com",
            Trust::Trusted,
            1,
            Auth::None,
            vec![],
        )
        .unwrap();
        c.status = Status::Active;
        assert!(c.serving());
        c.needs_reauth = true;
        assert!(!c.serving());
        c.needs_reauth = false;
        c.status = Status::Suspended;
        assert!(!c.serving());
    }

    #[test]
    fn ids_and_statuses() {
        for ok in ["c-abc", "c-A_b-9"] {
            assert!(Connection::valid_id(ok));
        }
        for bad in [
            "",
            "c-",
            "x-abc",
            "c-a/b",
            "c-a b",
            "c-../x",
            &format!("c-{}", "a".repeat(40)),
        ] {
            assert!(!Connection::valid_id(bad), "{bad}");
        }
        for s in [
            Status::Pending,
            Status::Unauthorized,
            Status::Active,
            Status::Suspended,
        ] {
            assert_eq!(Status::parse(s.as_str()), Some(s));
        }
        assert_eq!(Status::parse("deleted"), None);
    }

    #[test]
    fn round_trips_through_json() {
        let mut c = Connection::new(
            &TestRng::seeded(3),
            "n",
            "https://mcp.notion.com/mcp",
            Trust::Untrusted,
            60_000,
            Auth::Cimd,
            vec!["read".into()],
        )
        .unwrap();
        c.era = Some(Era::Modern.into());
        let s = serde_json::to_string(&c).unwrap();
        assert_eq!(serde_json::from_str::<Connection>(&s).unwrap(), c);
        assert!(s.contains(r#""auth":"cimd""#) && s.contains(r#""era":"modern""#));
    }
}
