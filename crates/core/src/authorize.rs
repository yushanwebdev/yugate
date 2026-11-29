//! `/authorize` request validation and authorization responses (endpoints E4
//! and E5; threats T2, T4, T8, T9; controls C9, C13, C15, C24).
//!
//! The adapter resolves the client first (allowlist, CIMD fetch through the
//! URL-policy wrapper) and hands this module the client's registered redirect
//! URIs. Everything here is a pure function of the request.

use crate::{
    pkce::{self, PkceError},
    redirect::{self, ResourceError},
    scope,
};

/// Raw query parameters. Duplicates matter, so `resource` is a list and every
/// other parameter is taken only if it appears once (the adapter passes `None`
/// for a repeated parameter).
#[derive(Debug, Clone, Default)]
pub struct RawAuthorize<'a> {
    pub response_type: Option<&'a str>,
    pub client_id: Option<&'a str>,
    pub redirect_uri: Option<&'a str>,
    pub state: Option<&'a str>,
    pub code_challenge: Option<&'a str>,
    pub code_challenge_method: Option<&'a str>,
    pub scope: Option<&'a str>,
    pub resource: Vec<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedAuthorize {
    pub client_id: String,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub code_challenge: String,
    /// Canonical resource, if the client sent one.
    pub resource: Option<String>,
    pub ignored_scopes: Vec<String>,
    /// Hash of the client's metadata document at request time; set by the router (C23).
    pub client_doc_hash: Option<String>,
}

/// Errors that must never redirect: the redirect URI cannot be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageError {
    MissingClient,
    MissingRedirect,
    /// `redirect_uri` is not registered for the client (or is not allowed at all).
    RedirectNotRegistered,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizeError {
    /// Show an error page; do not redirect.
    Page(PageError),
    /// Redirect to the (already validated) redirect URI with `error` and `iss`.
    Redirect {
        redirect_uri: String,
        state: Option<String>,
        error: &'static str,
    },
}

pub struct Gateway<'a> {
    /// The MCP URL, for example `https://gw.example.org/mcp`.
    pub mcp_url: &'a str,
}

/// Validate a request against the client's registered redirect URIs.
pub fn validate(
    raw: &RawAuthorize<'_>,
    registered_redirects: &[String],
    gw: &Gateway<'_>,
) -> Result<ValidatedAuthorize, AuthorizeError> {
    let client_id = raw
        .client_id
        .filter(|s| !s.is_empty())
        .ok_or(AuthorizeError::Page(PageError::MissingClient))?;
    let redirect_uri = raw
        .redirect_uri
        .filter(|s| !s.is_empty())
        .ok_or(AuthorizeError::Page(PageError::MissingRedirect))?;
    if !registered_redirects
        .iter()
        .any(|r| redirect::redirect_matches(r, redirect_uri))
    {
        return Err(AuthorizeError::Page(PageError::RedirectNotRegistered));
    }
    // From here on the redirect URI is trusted: errors go back to the client.
    let fail = |error: &'static str| AuthorizeError::Redirect {
        redirect_uri: redirect_uri.to_owned(),
        state: raw.state.map(str::to_owned),
        error,
    };
    if raw.response_type != Some("code") {
        return Err(fail("unsupported_response_type"));
    }
    let resource = match redirect::check_resource(&raw.resource, gw.mcp_url) {
        Ok(r) => r,
        Err(
            ResourceError::Multiple | ResourceError::Unparseable | ResourceError::WrongResource,
        ) => {
            return Err(fail("invalid_target"));
        }
    };
    match pkce::require_s256(raw.code_challenge_method) {
        Ok(()) => {}
        Err(PkceError::MissingMethod | PkceError::UnsupportedMethod) => {
            return Err(fail("invalid_request"));
        }
        Err(_) => unreachable!("require_s256 only returns method errors"),
    }
    let challenge = raw.code_challenge.ok_or_else(|| fail("invalid_request"))?;
    pkce::validate_challenge(challenge).map_err(|_| fail("invalid_request"))?;
    Ok(ValidatedAuthorize {
        client_id: client_id.to_owned(),
        redirect_uri: redirect_uri.to_owned(),
        state: raw.state.map(str::to_owned),
        code_challenge: challenge.to_owned(),
        resource,
        ignored_scopes: scope::effective(raw.scope).ignored,
        client_doc_hash: None,
    })
}

/// Build the redirect for an authorization response. `iss` is on every response,
/// errors included (RFC 9207, C25). Existing query parameters of the redirect
/// URI are kept.
#[must_use]
pub fn response_url(
    redirect_uri: &str,
    params: &[(&str, &str)],
    state: Option<&str>,
    iss: &str,
) -> Option<String> {
    let mut u = url::Url::parse(redirect_uri).ok()?;
    {
        let mut q = u.query_pairs_mut();
        for (k, v) in params {
            q.append_pair(k, v);
        }
        if let Some(s) = state {
            q.append_pair("state", s);
        }
        q.append_pair("iss", iss);
    }
    Some(u.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const MCP: &str = "https://gw.example.org/mcp";
    const CH: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    fn reg() -> Vec<String> {
        vec!["https://claude.ai/api/mcp/auth_callback".into()]
    }

    fn good() -> RawAuthorize<'static> {
        RawAuthorize {
            response_type: Some("code"),
            client_id: Some("https://claude.ai/oauth/mcp-oauth-client-metadata"),
            redirect_uri: Some("https://claude.ai/api/mcp/auth_callback"),
            state: Some("st"),
            code_challenge: Some(CH),
            code_challenge_method: Some("S256"),
            scope: Some("mcp mcp:extra"),
            resource: vec![MCP],
        }
    }

    fn v(raw: &RawAuthorize<'_>) -> Result<ValidatedAuthorize, AuthorizeError> {
        validate(raw, &reg(), &Gateway { mcp_url: MCP })
    }

    fn redirect_err(e: AuthorizeError) -> &'static str {
        match e {
            AuthorizeError::Redirect { error, .. } => error,
            AuthorizeError::Page(p) => panic!("expected redirect, got page {p:?}"),
        }
    }

    #[test]
    fn accepts_what_claude_sends() {
        let ok = v(&good()).unwrap();
        assert_eq!(ok.resource.as_deref(), Some(MCP));
        assert_eq!(ok.ignored_scopes, ["mcp:extra"]);
        assert_eq!(ok.state.as_deref(), Some("st"));
    }

    #[test]
    fn never_redirects_for_bad_client_or_redirect() {
        let mut r = good();
        r.client_id = None;
        assert_eq!(v(&r), Err(AuthorizeError::Page(PageError::MissingClient)));
        let mut r = good();
        r.redirect_uri = None;
        assert_eq!(v(&r), Err(AuthorizeError::Page(PageError::MissingRedirect)));
        for bad in [
            "https://evil.example/cb",
            "https://claude.ai/api/mcp/auth_callback/",
            "https://claude.ai/api/mcp/auth_callback?x=1",
            "http://claude.ai/api/mcp/auth_callback",
        ] {
            let mut r = good();
            r.redirect_uri = Some(bad);
            assert_eq!(
                v(&r),
                Err(AuthorizeError::Page(PageError::RedirectNotRegistered)),
                "{bad}"
            );
        }
    }

    #[test]
    fn parameter_errors_redirect_with_state() {
        let mut r = good();
        r.response_type = Some("token");
        assert_eq!(
            redirect_err(v(&r).unwrap_err()),
            "unsupported_response_type"
        );
        for (m, c) in [
            (None, Some(CH)),
            (Some("plain"), Some(CH)),
            (Some("S256"), None),
            (Some("S256"), Some("short")),
        ] {
            let mut r = good();
            r.code_challenge_method = m;
            r.code_challenge = c;
            assert_eq!(redirect_err(v(&r).unwrap_err()), "invalid_request");
        }
        let mut r = good();
        r.resource = vec!["https://gw.example.org/other"];
        assert_eq!(redirect_err(v(&r).unwrap_err()), "invalid_target");
        let mut r = good();
        r.resource = vec![MCP, MCP];
        assert_eq!(redirect_err(v(&r).unwrap_err()), "invalid_target");
        let mut r = good();
        r.response_type = None;
        let AuthorizeError::Redirect { state, .. } = v(&r).unwrap_err() else {
            panic!()
        };
        assert_eq!(state.as_deref(), Some("st"));
    }

    #[test]
    fn response_urls_carry_iss_and_state() {
        let u = response_url(
            "https://claude.ai/cb",
            &[("code", "abc")],
            Some("st"),
            "https://gw.example.org",
        )
        .unwrap();
        assert_eq!(
            u,
            "https://claude.ai/cb?code=abc&state=st&iss=https%3A%2F%2Fgw.example.org"
        );
        let e = response_url(
            "https://claude.ai/cb?x=1",
            &[("error", "access_denied")],
            None,
            "https://gw.example.org",
        )
        .unwrap();
        assert_eq!(
            e,
            "https://claude.ai/cb?x=1&error=access_denied&iss=https%3A%2F%2Fgw.example.org"
        );
        // Hostile state values are encoded, not interpreted.
        let h = response_url(
            "https://claude.ai/cb",
            &[],
            Some("a&iss=evil#x"),
            "https://gw.example.org",
        )
        .unwrap();
        assert!(!h.contains("#x") && h.contains("a%26iss%3Devil%23x"));
    }

    proptest! {
        #[test]
        fn never_panics_and_only_ok_for_registered_redirects(
            ru in "\\PC{0,80}", ci in "\\PC{0,40}", st in "\\PC{0,20}", ch in "\\PC{0,60}",
            m in prop::option::of("\\PC{0,6}"), rt in prop::option::of("\\PC{0,6}"),
            res in proptest::collection::vec("\\PC{0,50}", 0..3)
        ) {
            let raw = RawAuthorize {
                response_type: rt.as_deref(),
                client_id: Some(&ci),
                redirect_uri: Some(&ru),
                state: Some(&st),
                code_challenge: Some(&ch),
                code_challenge_method: m.as_deref(),
                scope: None,
                resource: res.iter().map(String::as_str).collect(),
            };
            if let Ok(ok) = v(&raw) {
                prop_assert_eq!(ok.redirect_uri.as_str(), "https://claude.ai/api/mcp/auth_callback");
                prop_assert_eq!(ok.code_challenge.len() >= 43, true);
            }
        }
    }
}
