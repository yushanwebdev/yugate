//! Redirect URIs and the `resource` parameter (threats T2, T4, T9; controls
//! C9, C15).
//!
//! - A redirect URI must be HTTPS, or HTTP to a loopback host (`localhost`,
//!   `127.0.0.1`, `[::1]`), with no userinfo and no fragment.
//! - Matching is exact string equality against a registered URI. The only
//!   exception is the port of a loopback *literal* (`127.0.0.1`, `[::1]`),
//!   per OAuth 2.1 §8.4.2. `localhost` is not a literal and gets no exception.
//! - `resource` is canonicalized (lowercase scheme and host, no trailing
//!   slash, bare origin accepted for a root MCP URL) and must name the MCP URL.

use url::{Host, Url};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectError {
    Unparseable,
    BadScheme,
    Userinfo,
    Fragment,
    NotLoopbackForHttp,
}

fn is_loopback_literal(host: &Host<&str>) -> bool {
    match host {
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
        Host::Domain(_) => false,
    }
}

fn is_loopback(host: &Host<&str>) -> bool {
    is_loopback_literal(host)
        || matches!(host, Host::Domain(d) if d.eq_ignore_ascii_case("localhost"))
}

pub fn validate_redirect_uri(raw: &str) -> Result<Url, RedirectError> {
    let url = Url::parse(raw).map_err(|_| RedirectError::Unparseable)?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(RedirectError::Userinfo);
    }
    if url.fragment().is_some() {
        return Err(RedirectError::Fragment);
    }
    match url.scheme() {
        "https" => Ok(url),
        "http" => {
            let host = url.host().ok_or(RedirectError::Unparseable)?;
            if is_loopback(&host) {
                Ok(url)
            } else {
                Err(RedirectError::NotLoopbackForHttp)
            }
        }
        _ => Err(RedirectError::BadScheme),
    }
}

/// Does `presented` match a registered redirect URI?
#[must_use]
pub fn redirect_matches(registered: &str, presented: &str) -> bool {
    if registered == presented {
        return validate_redirect_uri(presented).is_ok();
    }
    let (Ok(r), Ok(p)) = (
        validate_redirect_uri(registered),
        validate_redirect_uri(presented),
    ) else {
        return false;
    };
    let (Some(rh), Some(ph)) = (r.host(), p.host()) else {
        return false;
    };
    // Port exception: loopback literal over HTTP only, everything else identical.
    // Both strings must already be in the parser's normal form, so no
    // alternative spelling (control characters, `127.1`, `2130706433`, dot
    // segments, upper-case scheme) can ride on the exception.
    registered == r.as_str()
        && presented == p.as_str()
        && r.scheme() == "http"
        && p.scheme() == "http"
        && is_loopback_literal(&rh)
        && rh == ph
        && r.path() == p.path()
        && r.query() == p.query()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceError {
    /// More than one `resource` value.
    Multiple,
    Unparseable,
    /// Does not name the gateway's MCP URL.
    WrongResource,
}

fn canonical(u: &Url) -> String {
    let mut s = format!("{}://{}", u.scheme(), u.host_str().unwrap_or(""));
    if let Some(port) = u.port() {
        s.push(':');
        s.push_str(&port.to_string());
    }
    let path = u.path().trim_end_matches('/');
    s.push_str(path);
    if let Some(q) = u.query() {
        s.push('?');
        s.push_str(q);
    }
    s
}

/// Canonical form of a resource URI, or `None` if it has a fragment or is not
/// an absolute http(s) URL.
#[must_use]
pub fn canonicalize_resource(raw: &str) -> Option<String> {
    let u = Url::parse(raw).ok()?;
    if u.fragment().is_some() || !matches!(u.scheme(), "http" | "https") || u.host().is_none() {
        return None;
    }
    Some(canonical(&u))
}

/// Check the `resource` values of one request against the gateway's MCP URL
/// (`mcp_url`, for example `https://gw.example.com/mcp`). At most one value is
/// allowed. The bare origin (`https://gw.example.com`) is accepted too.
pub fn check_resource(values: &[&str], mcp_url: &str) -> Result<Option<String>, ResourceError> {
    let want = canonicalize_resource(mcp_url).ok_or(ResourceError::Unparseable)?;
    match values {
        [] => Ok(None),
        [one] => {
            let got = canonicalize_resource(one).ok_or(ResourceError::Unparseable)?;
            let origin = Url::parse(&want)
                .ok()
                .map(|u| format!("{}://{}", u.scheme(), u.host_str().unwrap_or("")))
                .unwrap_or_default();
            if got == want || got == origin {
                Ok(Some(want))
            } else {
                Err(ResourceError::WrongResource)
            }
        }
        _ => Err(ResourceError::Multiple),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn scheme_rules() {
        assert!(validate_redirect_uri("https://claude.ai/api/mcp/auth_callback").is_ok());
        assert!(validate_redirect_uri("http://127.0.0.1:8123/cb").is_ok());
        assert!(validate_redirect_uri("http://[::1]:8123/cb").is_ok());
        assert!(validate_redirect_uri("http://localhost:3000/cb").is_ok());
        assert_eq!(
            validate_redirect_uri("http://example.com/cb"),
            Err(RedirectError::NotLoopbackForHttp)
        );
        assert_eq!(
            validate_redirect_uri("myapp://cb"),
            Err(RedirectError::BadScheme)
        );
        assert_eq!(
            validate_redirect_uri("javascript:alert(1)"),
            Err(RedirectError::BadScheme)
        );
        assert_eq!(
            validate_redirect_uri("https://a@evil.example/cb"),
            Err(RedirectError::Userinfo)
        );
        assert_eq!(
            validate_redirect_uri("https://a.example/cb#x"),
            Err(RedirectError::Fragment)
        );
        // Look-alike loopback hosts are not loopback.
        assert!(validate_redirect_uri("http://127.0.0.1.evil.example/cb").is_err());
        assert!(validate_redirect_uri("http://localhost.evil.example/cb").is_err());
    }

    #[test]
    fn matching_table() {
        let m = redirect_matches;
        assert!(m("https://claude.ai/cb", "https://claude.ai/cb"));
        assert!(!m("https://claude.ai/cb", "https://claude.ai/cb/"));
        assert!(!m("https://claude.ai/cb", "https://claude.ai/CB"));
        assert!(!m("https://claude.ai/cb", "https://claude.ai/cb?x=1"));
        assert!(!m("https://claude.ai/cb", "https://claude.ai:444/cb"));
        // Loopback literal: port may differ.
        assert!(m("http://127.0.0.1:5000/cb", "http://127.0.0.1:61000/cb"));
        assert!(m("http://[::1]:5000/cb", "http://[::1]:6000/cb"));
        assert!(!m(
            "http://127.0.0.1:5000/cb",
            "http://127.0.0.1:6000/other"
        ));
        assert!(!m("http://127.0.0.1:5000/cb", "http://[::1]:5000/cb"));
        assert!(!m("http://127.0.0.1:5000/cb", "https://127.0.0.1:5000/cb"));
        // `localhost` is a name, not a literal: no exception.
        assert!(!m("http://localhost:5000/cb", "http://localhost:6000/cb"));
        assert!(m("http://localhost:5000/cb", "http://localhost:5000/cb"));
        // Exact match of an invalid URI still fails.
        assert!(!m("http://example.com/cb", "http://example.com/cb"));
    }

    #[test]
    fn resource_rules() {
        let mcp = "https://gw.example.com/mcp";
        let ok = Ok(Some(mcp.to_string()));
        assert_eq!(check_resource(&["https://gw.example.com/mcp"], mcp), ok);
        assert_eq!(check_resource(&["https://GW.example.com/mcp/"], mcp), ok);
        assert_eq!(check_resource(&["https://gw.example.com"], mcp), ok);
        assert_eq!(check_resource(&[], mcp), Ok(None));
        assert_eq!(
            check_resource(&["https://gw.example.com/other"], mcp),
            Err(ResourceError::WrongResource)
        );
        assert_eq!(
            check_resource(
                &["https://gw.example.com/mcp", "https://gw.example.com/mcp"],
                mcp
            ),
            Err(ResourceError::Multiple)
        );
        assert_eq!(
            check_resource(&["https://gw.example.com/mcp#f"], mcp),
            Err(ResourceError::Unparseable)
        );
        assert_eq!(
            check_resource(&["https://gw.example.com.evil.test/mcp"], mcp),
            Err(ResourceError::WrongResource)
        );
        assert_eq!(
            check_resource(&["not a url"], mcp),
            Err(ResourceError::Unparseable)
        );
    }

    #[test]
    fn no_alternate_spelling_rides_the_port_exception() {
        let reg = "http://127.0.0.1:5000/cb";
        assert!(redirect_matches(reg, "http://127.0.0.1:6000/cb"));
        for bad in [
            "http://127.0.0.1:6000/c\nb",
            "http://127.0.0.1:6000/c\tb",
            " http://127.0.0.1:6000/cb",
            "http://127.0.0.1:6000/cb ",
            "HTTP://127.0.0.1:6000/cb",
            "http://127.1:6000/cb",
            "http://2130706433:6000/cb",
            "http://0x7f.0.0.1:6000/cb",
            "http://127.0.0.1:6000/a/../cb",
            "http://127.0.0.1:6000/./cb",
            "http:\\\\127.0.0.1:6000/cb",
            "http://127.0.0.1:6000/cb#f",
            "http://localhost:6000/cb",
        ] {
            assert!(!redirect_matches(reg, bad), "{bad:?}");
        }
        // A noncanonical registered spelling does not get the exception either.
        assert!(!redirect_matches(
            "HTTP://127.0.0.1:5000/cb",
            "http://127.0.0.1:6000/cb"
        ));
        assert!(redirect_matches(
            "http://[::1]:5000/cb",
            "http://[::1]:7000/cb"
        ));
    }

    proptest! {
        #[test]
        fn loopback_port_only(p1 in (1u16..).prop_filter("80 is the default http port, spelled out it is not canonical", |p| *p != 80), p2 in (1u16..).prop_filter("same", |p| *p != 80), path in "/[a-z]{0,8}") {
            let r = format!("http://127.0.0.1:{p1}{path}");
            let p = format!("http://127.0.0.1:{p2}{path}");
            prop_assert!(redirect_matches(&r, &p));
        }

        #[test]
        fn match_is_symmetric_for_valid_inputs(a in "\\PC{0,60}", b in "\\PC{0,60}") {
            prop_assert_eq!(redirect_matches(&a, &b), redirect_matches(&b, &a));
        }

        #[test]
        fn never_panics(s in "\\PC{0,120}") {
            let _ = validate_redirect_uri(&s);
            let _ = canonicalize_resource(&s);
            let _ = check_resource(&[&s], "https://gw.example.com/mcp");
        }

        #[test]
        fn accepted_uris_are_https_or_loopback(s in "\\PC{0,120}") {
            if let Ok(u) = validate_redirect_uri(&s) {
                prop_assert!(u.scheme() == "https" || u.host_str().is_some_and(|h| h == "localhost" || h == "127.0.0.1" || h == "[::1]"));
                prop_assert!(u.fragment().is_none() && u.username().is_empty());
            }
        }

        // Differential check against the WHATWG parser the `url` crate implements:
        // whatever the matcher accepts must parse to the same scheme and host.
        #[test]
        fn accepted_match_has_same_origin_host(a in "[a-z:/.0-9\\[\\]-]{0,40}", b in "[a-z:/.0-9\\[\\]-]{0,40}") {
            if redirect_matches(&a, &b) {
                let (ua, ub) = (Url::parse(&a).unwrap(), Url::parse(&b).unwrap());
                prop_assert_eq!(ua.scheme(), ub.scheme());
                prop_assert_eq!(ua.host_str(), ub.host_str());
                prop_assert_eq!(ua.path(), ub.path());
            }
        }
    }
}
