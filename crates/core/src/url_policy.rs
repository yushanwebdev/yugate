//! Outbound URL policy for every fetch the gateway makes (threat T11, C26).
//!
//! The adapter's fetch wrapper calls [`check_outbound`] before any request:
//! HTTPS on 443 only, no IP literals in any notation (the WHATWG parser turns
//! `2130706433` and `0x7f.1` into IPv4, which is then refused), no
//! single-label or internal-looking names, no userinfo or fragment, and the
//! gateway's own names and zone blocked by name. Redirects, byte caps and
//! deadlines are the wrapper's job (`redirect: manual`, streamed cap).

use url::{Host, Url};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlPolicyError {
    Unparseable,
    NotHttps,
    BadPort,
    Userinfo,
    Fragment,
    IpLiteral,
    SingleLabel,
    InternalName,
    TrailingDot,
    OwnHost,
}

const INTERNAL_SUFFIXES: &[&str] = &[
    "internal",
    "local",
    "localhost",
    "localdomain",
    "lan",
    "home",
    "corp",
    "intranet",
    "private",
    "home.arpa",
    "in-addr.arpa",
    "ip6.arpa",
    "onion",
    "test",
    "invalid",
    "example",
];

fn has_suffix(host: &str, suffix: &str) -> bool {
    host == suffix || host.strip_suffix(suffix).is_some_and(|p| p.ends_with('.'))
}

/// Validate `raw` for an outbound request. `blocked` lists the gateway's own
/// hostnames and zone (a name blocks itself and all subdomains).
pub fn check_outbound(raw: &str, blocked: &[&str]) -> Result<Url, UrlPolicyError> {
    let url = Url::parse(raw).map_err(|_| UrlPolicyError::Unparseable)?;
    if url.scheme() != "https" {
        return Err(UrlPolicyError::NotHttps);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UrlPolicyError::Userinfo);
    }
    if url.fragment().is_some() {
        return Err(UrlPolicyError::Fragment);
    }
    if url.port().is_some_and(|p| p != 443) {
        return Err(UrlPolicyError::BadPort);
    }
    let host = match url.host() {
        Some(Host::Domain(d)) => d.to_ascii_lowercase(),
        Some(Host::Ipv4(_) | Host::Ipv6(_)) => return Err(UrlPolicyError::IpLiteral),
        None => return Err(UrlPolicyError::Unparseable),
    };
    if host.ends_with('.') {
        return Err(UrlPolicyError::TrailingDot);
    }
    if !host.contains('.') {
        return Err(UrlPolicyError::SingleLabel);
    }
    if INTERNAL_SUFFIXES.iter().any(|s| has_suffix(&host, s)) {
        return Err(UrlPolicyError::InternalName);
    }
    if blocked
        .iter()
        .any(|b| has_suffix(&host, &b.to_ascii_lowercase()))
    {
        return Err(UrlPolicyError::OwnHost);
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const OWN: &[&str] = &["gw.example.org", "admin.example.org"];

    #[test]
    fn table() {
        let ok = |u: &str| check_outbound(u, OWN).is_ok();
        let err = |u: &str| check_outbound(u, OWN).unwrap_err();
        assert!(ok("https://mcp.notion.com/mcp"));
        assert!(ok("https://accounts.google.com:443/o/oauth2/v2/auth?x=1"));
        assert_eq!(err("http://mcp.notion.com/mcp"), UrlPolicyError::NotHttps);
        assert_eq!(err("https://mcp.notion.com:8443/"), UrlPolicyError::BadPort);
        assert_eq!(err("https://u:p@mcp.notion.com/"), UrlPolicyError::Userinfo);
        assert_eq!(err("https://mcp.notion.com/#x"), UrlPolicyError::Fragment);
        for ip in [
            "https://127.0.0.1/",
            "https://2130706433/",
            "https://0x7f.0.0.1/",
            "https://0177.0.0.1/",
            "https://127.1/",
            "https://[::1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://169.254.169.254/latest",
            "https://10.0.0.1/",
        ] {
            assert_eq!(err(ip), UrlPolicyError::IpLiteral, "{ip}");
        }
        assert_eq!(err("https://intranet/"), UrlPolicyError::SingleLabel);
        assert_eq!(err("https://localhost/"), UrlPolicyError::SingleLabel);
        assert_eq!(err("https://db.internal/"), UrlPolicyError::InternalName);
        assert_eq!(err("https://x.local/"), UrlPolicyError::InternalName);
        assert_eq!(err("https://a.b.localhost/"), UrlPolicyError::InternalName);
        assert_eq!(
            err("https://metadata.google.internal./"),
            UrlPolicyError::TrailingDot
        );
        assert_eq!(err("https://gw.example.org/"), UrlPolicyError::OwnHost);
        assert_eq!(err("https://API.GW.example.org/x"), UrlPolicyError::OwnHost);
        assert!(ok("https://notgw.example.org.evil.com/"));
        assert!(ok("https://xgw.example.org/")); // different label, not a subdomain
        assert_eq!(err("not a url"), UrlPolicyError::Unparseable);
        assert_eq!(err("file:///etc/passwd"), UrlPolicyError::NotHttps);
    }

    proptest! {
        #[test]
        fn never_panics(s in "\\PC{0,120}") {
            let _ = check_outbound(&s, OWN);
        }

        #[test]
        fn accepted_urls_are_public_https_names(s in "\\PC{0,100}") {
            if let Ok(u) = check_outbound(&s, OWN) {
                prop_assert_eq!(u.scheme(), "https");
                prop_assert!(matches!(u.host(), Some(Host::Domain(d)) if d.contains('.')));
                prop_assert!(u.port().is_none());
            }
        }

        #[test]
        fn any_ipv4_in_any_form_is_refused(a in any::<u8>(), b in any::<u8>(), c in any::<u8>(), d in any::<u8>()) {
            let dotted = format!("https://{a}.{b}.{c}.{d}/");
            let decimal = format!("https://{}/", u32::from_be_bytes([a, b, c, d]));
            let hex = format!("https://0x{:x}/", u32::from_be_bytes([a, b, c, d]));
            for u in [dotted, decimal, hex] {
                prop_assert_eq!(check_outbound(&u, OWN).unwrap_err(), UrlPolicyError::IpLiteral);
            }
        }

        #[test]
        fn subdomains_of_blocked_names_are_refused(sub in "[a-z0-9]{1,10}") {
            let u = format!("https://{sub}.gw.example.org/");
            prop_assert_eq!(check_outbound(&u, OWN).unwrap_err(), UrlPolicyError::OwnHost);
        }
    }
}
