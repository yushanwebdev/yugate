//! Origin validation (threat T12, control C27, decisions DD2).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginDecision {
    Allow,
    Deny,
}

/// MCP endpoint rule: an absent `Origin` is a non-browser client and allowed;
/// a present one must equal the gateway's origin or one of `allowed`.
#[must_use]
pub fn check_mcp(origin: Option<&str>, own_origin: &str, allowed: &[&str]) -> OriginDecision {
    match origin {
        None => OriginDecision::Allow,
        Some(o) if o == own_origin || allowed.contains(&o) => OriginDecision::Allow,
        Some(_) => OriginDecision::Deny,
    }
}

/// Consent POST rule: the gateway's own origin, or `null` only together with
/// `Sec-Fetch-Site: same-origin`. An absent Origin is denied (browsers send it
/// on cross-origin and form POSTs).
#[must_use]
pub fn check_consent(
    origin: Option<&str>,
    sec_fetch_site: Option<&str>,
    own_origin: &str,
) -> OriginDecision {
    match origin {
        Some(o) if o == own_origin => OriginDecision::Allow,
        Some("null") if sec_fetch_site == Some("same-origin") => OriginDecision::Allow,
        _ => OriginDecision::Deny,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use OriginDecision::{Allow, Deny};

    const OWN: &str = "https://gw.example.org";

    #[test]
    fn mcp_table() {
        assert_eq!(check_mcp(None, OWN, &[]), Allow);
        assert_eq!(check_mcp(Some(OWN), OWN, &[]), Allow);
        assert_eq!(
            check_mcp(Some("https://claude.ai"), OWN, &["https://claude.ai"]),
            Allow
        );
        assert_eq!(check_mcp(Some("null"), OWN, &[]), Deny);
        assert_eq!(check_mcp(Some("http://gw.example.org"), OWN, &[]), Deny);
        assert_eq!(
            check_mcp(Some("https://gw.example.org:8443"), OWN, &[]),
            Deny
        );
        assert_eq!(check_mcp(Some("https://evil.example"), OWN, &[]), Deny);
    }

    #[test]
    fn consent_table() {
        assert_eq!(check_consent(Some(OWN), None, OWN), Allow);
        assert_eq!(check_consent(Some("null"), Some("same-origin"), OWN), Allow);
        assert_eq!(check_consent(Some("null"), Some("cross-site"), OWN), Deny);
        assert_eq!(check_consent(Some("null"), Some("same-site"), OWN), Deny);
        assert_eq!(check_consent(Some("null"), None, OWN), Deny);
        assert_eq!(check_consent(None, Some("same-origin"), OWN), Deny);
        assert_eq!(
            check_consent(Some("https://evil.example"), Some("same-origin"), OWN),
            Deny
        );
    }
}
