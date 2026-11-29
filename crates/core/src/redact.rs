//! Log redaction (threat T15, control C32). Every log line and audit field the
//! adapter writes goes through these functions; a canary test in the adapter
//! checks that no secret reaches a sink.

const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cf-access-jwt-assertion",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-csrf-token",
];

const SENSITIVE_PARAMS: &[&str] = &[
    "code",
    "refresh_token",
    "access_token",
    "id_token",
    "code_verifier",
    "client_secret",
    "token",
    "assertion",
    "csrf",
    "csrf_token",
];

pub const REDACTED: &str = "[redacted]";

#[must_use]
pub fn is_sensitive_header(name: &str) -> bool {
    SENSITIVE_HEADERS
        .iter()
        .any(|h| h.eq_ignore_ascii_case(name))
}

#[must_use]
pub fn is_sensitive_param(name: &str) -> bool {
    SENSITIVE_PARAMS
        .iter()
        .any(|p| p.eq_ignore_ascii_case(name))
}

#[must_use]
pub fn header_value<'a>(name: &str, value: &'a str) -> &'a str {
    if is_sensitive_header(name) {
        REDACTED
    } else {
        value
    }
}

/// Redact the values of sensitive parameters in a query string or a
/// form-encoded body. Parameter order and names are preserved.
#[must_use]
pub fn form_or_query(s: &str) -> String {
    s.split('&')
        .map(|pair| match pair.split_once('=') {
            Some((k, _)) if is_sensitive_param(&percent_decode(k)) => format!("{k}={REDACTED}"),
            _ => pair.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn percent_decode(s: &str) -> String {
    // A parameter name is everything before the first `=`, so parse it alone as a key.
    url::form_urlencoded::parse(s.as_bytes())
        .next()
        .map_or_else(String::new, |(k, _)| k.into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn headers() {
        assert_eq!(header_value("Authorization", "Bearer abc"), REDACTED);
        assert_eq!(header_value("CF-Access-JWT-Assertion", "eyJ"), REDACTED);
        assert_eq!(header_value("Cookie", "__Host-s=1"), REDACTED);
        assert_eq!(header_value("User-Agent", "x"), "x");
    }

    #[test]
    fn forms_and_queries() {
        let s = form_or_query(
            "grant_type=refresh_token&refresh_token=SECRET&client_id=c&code_verifier=V&co%64e=C2",
        );
        assert_eq!(
            s,
            "grant_type=refresh_token&refresh_token=[redacted]&client_id=c&code_verifier=[redacted]&co%64e=[redacted]"
        );
        assert!(!s.contains("SECRET") && !s.contains("C2"));
        assert_eq!(form_or_query(""), "");
        // Encoded and upper-case names are caught too.
        assert_eq!(form_or_query("Client_Secret=U"), "Client_Secret=[redacted]");
        assert_eq!(
            form_or_query("%72efresh_token=S"),
            "%72efresh_token=[redacted]"
        );
        assert_eq!(form_or_query("CODE=T"), "CODE=[redacted]");
        assert_eq!(form_or_query("a+b=1&code%2B=2"), "a+b=1&code%2B=2");
        assert_eq!(form_or_query("code"), "code");
    }

    proptest! {
        #[test]
        fn canary_never_survives(canary in "[A-Za-z0-9]{12,20}", name in prop::sample::select(SENSITIVE_PARAMS.to_vec())) {
            let out = form_or_query(&format!("a=1&{name}={canary}&b=2"));
            prop_assert!(!out.contains(&canary));
        }
    }
}
