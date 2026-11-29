//! The discovery documents (endpoints E1 to E3; RFC 9728, RFC 8414, RFC 9207).
//!
//! Issuer and resource URLs come from configuration, never from the `Host`
//! header (T12, decisions DD6).

use serde_json::{Value, json};

#[derive(Debug, Clone)]
pub struct Urls {
    /// `https://<gw>`, no trailing slash.
    pub issuer: String,
}

impl Urls {
    #[must_use]
    pub fn new(gateway_host: &str) -> Self {
        Self {
            issuer: format!("https://{gateway_host}"),
        }
    }

    #[must_use]
    pub fn mcp(&self) -> String {
        format!("{}/mcp", self.issuer)
    }
}

/// E1 and E2 (E2 is deviation D6: the root document returns the same body).
#[must_use]
pub fn protected_resource(u: &Urls) -> Value {
    json!({
        "resource": u.mcp(),
        "authorization_servers": [u.issuer],
        "scopes_supported": ["mcp"],
        "bearer_methods_supported": ["header"],
    })
}

/// E3. No `offline_access`, public clients only (D7), CIMD supported.
#[must_use]
pub fn authorization_server(u: &Urls) -> Value {
    json!({
        "issuer": u.issuer,
        "authorization_endpoint": format!("{}/authorize", u.issuer),
        "token_endpoint": format!("{}/token", u.issuer),
        "registration_endpoint": format!("{}/register", u.issuer),
        "revocation_endpoint": format!("{}/revoke", u.issuer),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "revocation_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": ["mcp"],
        "client_id_metadata_document_supported": true,
        "authorization_response_iss_parameter_supported": true,
    })
}

/// The `WWW-Authenticate` value for a 401 from `/mcp` (E10).
#[must_use]
pub fn www_authenticate(u: &Urls, invalid_token: bool) -> String {
    let err = if invalid_token {
        ", error=\"invalid_token\""
    } else {
        ""
    };
    format!(
        "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource/mcp\", scope=\"mcp\"{err}",
        u.issuer
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documents_match_the_design() {
        let u = Urls::new("gw.example.org");
        let p = protected_resource(&u);
        assert_eq!(p["resource"], "https://gw.example.org/mcp");
        assert_eq!(p["authorization_servers"][0], "https://gw.example.org");
        assert_eq!(p["scopes_supported"], json!(["mcp"]));
        let a = authorization_server(&u);
        assert_eq!(a["issuer"], "https://gw.example.org");
        assert_eq!(a["code_challenge_methods_supported"], json!(["S256"]));
        assert_eq!(a["token_endpoint_auth_methods_supported"], json!(["none"]));
        assert_eq!(a["authorization_response_iss_parameter_supported"], true);
        assert!(!a.to_string().contains("offline_access"));
        assert!(!p.to_string().contains("offline_access"));
    }

    #[test]
    fn challenge_points_at_the_path_inserted_document() {
        let u = Urls::new("gw.example.org");
        assert_eq!(
            www_authenticate(&u, false),
            "Bearer resource_metadata=\"https://gw.example.org/.well-known/oauth-protected-resource/mcp\", scope=\"mcp\""
        );
        assert!(www_authenticate(&u, true).ends_with(", error=\"invalid_token\""));
    }
}
