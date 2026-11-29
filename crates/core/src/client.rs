//! Client identity: the allowlist, Client ID Metadata Documents and dynamic
//! registration (threat T8; controls C23, C26; endpoints E4, E8).

use serde::Deserialize;
use sha2::{Digest, Sha256};
use url::Url;

use crate::{redirect, url_policy};

pub const CIMD_MAX_BYTES: usize = 5 * 1024;
pub const CLIENT_NAME_MAX: usize = 64;

/// Hosts whose client_ids may reach consent (C23). Matching is on the exact
/// host of an `https` client_id URL.
#[derive(Debug, Clone, Default)]
pub struct Allowlist {
    hosts: Vec<String>,
}

impl Allowlist {
    #[must_use]
    pub fn new<I: IntoIterator<Item = S>, S: AsRef<str>>(hosts: I) -> Self {
        Self {
            hosts: hosts
                .into_iter()
                .map(|h| h.as_ref().to_ascii_lowercase())
                .collect(),
        }
    }

    #[must_use]
    pub fn allows(&self, client_id: &str) -> bool {
        client_id_host(client_id).is_some_and(|h| self.hosts.contains(&h))
    }
}

/// The host of a URL-form client_id, or `None` if it is not one.
#[must_use]
pub fn client_id_host(client_id: &str) -> Option<String> {
    let u = Url::parse(client_id).ok()?;
    (u.scheme() == "https").then(|| u.host_str().map(str::to_ascii_lowercase))?
}

/// A client_id the gateway may fetch as a CIMD URL (CIMD §3): https, a path,
/// no fragment, no userinfo, no dot segments, and it passes the outbound URL policy.
#[must_use]
pub fn is_cimd_client_id(client_id: &str, blocked: &[&str]) -> bool {
    let Ok(u) = url_policy::check_outbound(client_id, blocked) else {
        return false;
    };
    u.path().len() > 1
        && !u.path().split('/').any(|s| s == "." || s == "..")
        && u.as_str() == client_id
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cimd {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    /// Hash of the whole document; consent is tied to it (C23).
    pub document_hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CimdError {
    TooLarge,
    NotJson,
    /// `client_id` in the document is not the URL it was fetched from.
    ClientIdMismatch,
    NoRedirectUris,
    BadRedirectUri,
    /// Declares a secret or a confidential auth method.
    NotPublicClient,
    /// Declares grant types other than authorization_code / refresh_token.
    BadGrantTypes,
}

#[derive(Deserialize)]
struct RawCimd {
    client_id: Option<String>,
    client_name: Option<String>,
    redirect_uris: Option<Vec<String>>,
    grant_types: Option<Vec<String>>,
    token_endpoint_auth_method: Option<String>,
    client_secret: Option<serde_json::Value>,
}

/// Parse a fetched CIMD. `fetched_from` is the URL the document was served from.
pub fn parse_cimd(fetched_from: &str, body: &[u8]) -> Result<Cimd, CimdError> {
    if body.len() > CIMD_MAX_BYTES {
        return Err(CimdError::TooLarge);
    }
    let raw: RawCimd = serde_json::from_slice(body).map_err(|_| CimdError::NotJson)?;
    if raw.client_id.as_deref() != Some(fetched_from) {
        return Err(CimdError::ClientIdMismatch);
    }
    if raw.client_secret.is_some()
        || raw
            .token_endpoint_auth_method
            .as_deref()
            .is_some_and(|m| m != "none")
    {
        return Err(CimdError::NotPublicClient);
    }
    // urn:ietf:params:oauth:grant-type:jwt-bearer is declared by claude.ai and ignored.
    if raw
        .grant_types
        .as_ref()
        .is_some_and(|g| !g.iter().any(|t| t == "authorization_code") && !g.is_empty())
    {
        return Err(CimdError::BadGrantTypes);
    }
    let uris = raw
        .redirect_uris
        .filter(|u| !u.is_empty())
        .ok_or(CimdError::NoRedirectUris)?;
    if uris.len() > 8
        || uris
            .iter()
            .any(|u| redirect::validate_redirect_uri(u).is_err())
    {
        return Err(CimdError::BadRedirectUri);
    }
    Ok(Cimd {
        client_id: fetched_from.to_owned(),
        client_name: normalize_name(raw.client_name.as_deref().unwrap_or("")),
        redirect_uris: uris,
        document_hash: hex(&Sha256::digest(body)),
    })
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// Make a client-supplied name safe to show: drop control, format (including
/// bidirectional and tag) and private-use characters, collapse whitespace, cap
/// the length. Escaping for HTML is a separate step in the page builder.
#[must_use]
pub fn normalize_name(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_control() && !is_invisible(*c))
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let cut: String = collapsed.chars().take(CLIENT_NAME_MAX).collect();
    cut.trim_end().to_owned()
}

/// Invisible, bidirectional, tag and private-use code points (also used for
/// tool definitions, C4).
#[must_use]
pub fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}'..='\u{1160}' | '\u{17B4}'..='\u{17B5}'
        | '\u{180B}'..='\u{180F}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{206F}' | '\u{3164}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{FFA0}'
        | '\u{2800}' | '\u{1D173}'..='\u{1D17A}' | '\u{FFF0}'..='\u{FFFB}' | '\u{E0000}'..='\u{E0FFF}' | '\u{E000}'..='\u{F8FF}'
        | '\u{F0000}'..='\u{10FFFF}')
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DcrRequest {
    pub redirect_uris: Vec<String>,
    pub client_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DcrError {
    NotJson,
    NoRedirectUris,
    /// Maps to `invalid_redirect_uri`.
    BadRedirectUri,
    TooLarge,
}

/// RFC 7591 request validation (E8). Auth-method requests are not an error:
/// the response always says `none` (D7).
pub fn parse_dcr(body: &[u8]) -> Result<DcrRequest, DcrError> {
    if body.len() > 8 * 1024 {
        return Err(DcrError::TooLarge);
    }
    let raw: RawCimd = serde_json::from_slice(body).map_err(|_| DcrError::NotJson)?;
    let uris = raw
        .redirect_uris
        .filter(|u| !u.is_empty())
        .ok_or(DcrError::NoRedirectUris)?;
    if uris.len() > 8
        || uris
            .iter()
            .any(|u| redirect::validate_redirect_uri(u).is_err())
    {
        return Err(DcrError::BadRedirectUri);
    }
    Ok(DcrRequest {
        redirect_uris: uris,
        client_name: normalize_name(raw.client_name.as_deref().unwrap_or("")),
    })
}

/// A dynamically registered client as stored. It cannot reach consent until
/// the owner approves it in admin (C23).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, Deserialize)]
pub struct DcrClient {
    pub redirect_uris: Vec<String>,
    pub client_name: String,
    pub approved: bool,
    /// When it registered, in ms; 0 on rows from before this field (never purged).
    #[serde(default)]
    pub created_at: u64,
}

pub const DCR_PREFIX: &str = "dcr-";

#[must_use]
pub fn dcr_key(client_id: &str) -> String {
    format!("client:{client_id}")
}

#[must_use]
pub fn is_dcr_id(client_id: &str) -> bool {
    client_id.strip_prefix(DCR_PREFIX).is_some_and(|r| {
        r.len() == 22
            && r.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    const ID: &str = "https://claude.ai/oauth/mcp-oauth-client-metadata";

    fn doc(mutate: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
        let mut d = json!({
            "client_id": ID, "client_name": "Claude", "client_uri": "https://claude.ai",
            "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
            "grant_types": ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"],
            "response_types": ["code"], "token_endpoint_auth_method": "none"
        });
        mutate(&mut d);
        d.to_string().into_bytes()
    }

    #[test]
    fn allowlist_matches_exact_hosts_only() {
        let a = Allowlist::new(["claude.ai", "chatgpt.com"]);
        assert!(a.allows(ID));
        assert!(a.allows("https://CLAUDE.ai/x"));
        assert!(!a.allows("https://evil.claude.ai/x"));
        assert!(!a.allows("https://claude.ai.evil.example/x"));
        assert!(!a.allows("http://claude.ai/x"));
        assert!(!a.allows("claude.ai"));
        assert!(!a.allows("https://user@claude.ai.evil.example/"));
        assert!(!a.allows("dcr-abc123"));
    }

    #[test]
    fn cimd_client_id_shape() {
        assert!(is_cimd_client_id(ID, &["gw.example.org"]));
        assert!(!is_cimd_client_id("https://claude.ai", &[]), "needs a path");
        assert!(
            !is_cimd_client_id("https://claude.ai/a/../b", &[]),
            "dot segments (normalized by the parser, so not byte-identical)"
        );
        assert!(!is_cimd_client_id("https://claude.ai/x#f", &[]));
        assert!(!is_cimd_client_id("https://127.0.0.1/x", &[]));
        assert!(!is_cimd_client_id(
            "https://gw.example.org/x",
            &["gw.example.org"]
        ));
        assert!(!is_cimd_client_id("https://claude.ai:8443/x", &[]));
        assert!(
            !is_cimd_client_id("HTTPS://Claude.ai/x", &[]),
            "must be in normalized form"
        );
    }

    #[test]
    fn accepts_claudes_real_document() {
        let c = parse_cimd(ID, &doc(|_| {})).unwrap();
        assert_eq!(c.client_name, "Claude");
        assert_eq!(c.redirect_uris, ["https://claude.ai/api/mcp/auth_callback"]);
        assert_eq!(c.document_hash.len(), 64);
        // The hash changes when the document changes.
        let c2 = parse_cimd(ID, &doc(|d| d["client_name"] = json!("Claude 2"))).unwrap();
        assert_ne!(c.document_hash, c2.document_hash);
    }

    #[test]
    fn rejects_bad_documents() {
        use CimdError::*;
        let e = |b: Vec<u8>| parse_cimd(ID, &b).unwrap_err();
        assert_eq!(
            e(doc(|d| d["client_id"] = json!("https://other.example/x"))),
            ClientIdMismatch
        );
        assert_eq!(
            e(doc(|d| {
                d.as_object_mut().unwrap().remove("client_id");
            })),
            ClientIdMismatch
        );
        assert_eq!(
            e(doc(|d| {
                d.as_object_mut().unwrap().remove("redirect_uris");
            })),
            NoRedirectUris
        );
        assert_eq!(e(doc(|d| d["redirect_uris"] = json!([]))), NoRedirectUris);
        assert_eq!(
            e(doc(
                |d| d["redirect_uris"] = json!(["http://evil.example/cb"])
            )),
            BadRedirectUri
        );
        assert_eq!(
            e(doc(|d| d["redirect_uris"] = json!(["myapp://cb"]))),
            BadRedirectUri
        );
        assert_eq!(
            e(doc(
                |d| d["token_endpoint_auth_method"] = json!("client_secret_basic")
            )),
            NotPublicClient
        );
        assert_eq!(e(doc(|d| d["client_secret"] = json!("s"))), NotPublicClient);
        assert_eq!(
            e(doc(|d| d["grant_types"] = json!(["client_credentials"]))),
            BadGrantTypes
        );
        assert_eq!(e(b"not json".to_vec()), NotJson);
        assert_eq!(e(vec![b' '; CIMD_MAX_BYTES + 1]), TooLarge);
        assert_eq!(
            e(doc(|d| d["redirect_uris"] = json!([
                "https://a.example/1",
                "https://a.example/2",
                "https://a.example/3",
                "https://a.example/4",
                "https://a.example/5",
                "https://a.example/6",
                "https://a.example/7",
                "https://a.example/8",
                "https://a.example/9"
            ]))),
            BadRedirectUri
        );
    }

    #[test]
    fn names_are_cleaned() {
        assert_eq!(normalize_name("  Claude \n\t Code  "), "Claude Code");
        assert_eq!(normalize_name("Trusted\u{202E}drowssap"), "Trusteddrowssap");
        assert_eq!(
            normalize_name("a\u{200B}b\u{FEFF}c\u{E0041}d\u{0007}e"),
            "abcde"
        );
        assert_eq!(
            normalize_name(&"x".repeat(200)).chars().count(),
            CLIENT_NAME_MAX
        );
        assert_eq!(
            normalize_name("<script>alert(1)</script>"),
            "<script>alert(1)</script>",
            "escaping is the page builder's job"
        );
    }

    #[test]
    fn dcr_ids() {
        assert!(is_dcr_id("dcr-AAAAAAAAAAAAAAAAAAAAAA"));
        assert!(!is_dcr_id("dcr-short"));
        assert!(!is_dcr_id("AAAAAAAAAAAAAAAAAAAAAA"));
        assert!(!is_dcr_id("dcr-AAAAAAAAAAAAAAAAAAAAA/"));
        assert_eq!(dcr_key("dcr-x"), "client:dcr-x");
    }

    #[test]
    fn dcr_rules() {
        let ok = parse_dcr(br#"{"redirect_uris":["https://app.example/cb"],"client_name":"App","token_endpoint_auth_method":"client_secret_post"}"#).unwrap();
        assert_eq!(ok.client_name, "App");
        assert_eq!(parse_dcr(b"{}").unwrap_err(), DcrError::NoRedirectUris);
        assert_eq!(
            parse_dcr(br#"{"redirect_uris":["http://evil.example/cb"]}"#).unwrap_err(),
            DcrError::BadRedirectUri
        );
        assert_eq!(parse_dcr(b"[").unwrap_err(), DcrError::NotJson);
        assert!(parse_dcr(br#"{"redirect_uris":["http://127.0.0.1:9/cb"]}"#).is_ok());
    }

    proptest! {
        #[test]
        fn names_never_contain_invisible_or_control(s in "\\PC{0,100}") {
            let n = normalize_name(&s);
            prop_assert!(n.chars().all(|c| !c.is_control() && !is_invisible(c)));
            prop_assert!(n.chars().count() <= CLIENT_NAME_MAX);
            prop_assert!(!n.starts_with(' ') && !n.ends_with(' '));
        }

        #[test]
        fn parsers_never_panic(b in proptest::collection::vec(any::<u8>(), 0..300)) {
            let _ = parse_cimd(ID, &b);
            let _ = parse_dcr(&b);
        }
    }
}
