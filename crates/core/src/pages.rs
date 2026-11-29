//! HTML the gateway serves itself: the consent page and the plain result
//! pages (endpoint E5; controls C5, C8; threat T4).
//!
//! Everything a client or a profile supplies is escaped here, and the pages
//! carry no scripts, styles loaded from elsewhere, images or logos. The
//! adapter sends [`CSP`] and the other headers in [`HEADERS`] with every page.

use std::fmt::Write;

/// Content-Security-Policy for every page (C8). There is deliberately no
/// `form-action`: browsers apply it to the redirect that answers the consent
/// POST, which must leave for the client's redirect URI.
pub const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; \
frame-ancestors 'none'; base-uri 'none'";

pub const HEADERS: [(&str, &str); 6] = [
    ("Content-Type", "text/html; charset=utf-8"),
    ("Content-Security-Policy", CSP),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
];

#[must_use]
pub fn escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

const STYLE: &str = "body{font:16px/1.5 system-ui,sans-serif;max-width:34rem;margin:2rem auto;padding:0 1rem}\
dl{display:grid;grid-template-columns:max-content 1fr;gap:.25rem 1rem}dt{font-weight:600}dd{margin:0;word-break:break-all}\
fieldset{margin:1rem 0}button{font:inherit;padding:.5rem 1rem;margin-right:.5rem}";

fn shell(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{}</title><style>{STYLE}</style></head><body>{body}</body></html>",
        escape(title)
    )
}

pub struct ProfileChoice<'a> {
    pub name: &'a str,
    pub version: u32,
    pub description: &'a str,
}

pub struct ConsentView<'a> {
    pub request_id: &'a str,
    pub csrf: &'a str,
    /// Cleaned, length-limited display name from the client's metadata. Never trusted.
    pub client_name: &'a str,
    pub client_id: &'a str,
    pub client_host: &'a str,
    pub redirect_uri: &'a str,
    pub ignored_scopes: &'a [String],
    pub profiles: &'a [ProfileChoice<'a>],
}

/// The consent page: shows who is asking, where the code will go, and a
/// profile picker with nothing preselected.
#[must_use]
pub fn consent(v: &ConsentView<'_>) -> String {
    let mut b = String::new();
    let _ = write!(
        b,
        "<h1>Authorize an app</h1>\
<p>An app wants to connect to your gateway.</p>\
<dl><dt>App name (self-declared)</dt><dd>{}</dd>\
<dt>Identity</dt><dd>{}</dd>\
<dt>Host</dt><dd><strong>{}</strong></dd>\
<dt>Returns to</dt><dd>{}</dd>\
<dt>Access</dt><dd>mcp</dd></dl>",
        escape(v.client_name),
        escape(v.client_id),
        escape(v.client_host),
        escape(v.redirect_uri),
    );
    if !v.ignored_scopes.is_empty() {
        let list = v
            .ignored_scopes
            .iter()
            .map(|s| escape(s))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = write!(b, "<p>Ignored scopes: {list}</p>");
    }
    let _ = write!(
        b,
        "<form method=\"post\" action=\"/authorize/consent\" autocomplete=\"off\">\
<input type=\"hidden\" name=\"request_id\" value=\"{}\">\
<input type=\"hidden\" name=\"csrf\" value=\"{}\">\
<fieldset><legend>Choose a profile</legend>",
        escape(v.request_id),
        escape(v.csrf),
    );
    for (i, p) in v.profiles.iter().enumerate() {
        let _ = write!(
            b,
            "<p><label><input type=\"radio\" name=\"profile\" value=\"{}\" id=\"p{i}\"> {} <small>version {}. {}</small></label></p>",
            escape(&format!("{}@{}", p.name, p.version)),
            escape(p.name),
            p.version,
            escape(p.description),
        );
    }
    b.push_str(
        "</fieldset><button type=\"submit\" name=\"decision\" value=\"approve\">Approve</button>\
<button type=\"submit\" name=\"decision\" value=\"deny\">Deny</button></form>",
    );
    shell("Authorize an app", &b)
}

/// A page with only a message. `heading` and `text` are static strings chosen
/// by the gateway, never request data.
#[must_use]
pub fn notice(heading: &str, text: &str) -> String {
    shell(
        heading,
        &format!("<h1>{}</h1><p>{}</p>", escape(heading), escape(text)),
    )
}

#[must_use]
pub fn invalid_request() -> String {
    notice(
        "Request not valid",
        "This authorization request cannot be completed. Return to the app and start again.",
    )
}

#[must_use]
pub fn already_handled() -> String {
    notice(
        "Already handled",
        "This request was already answered. You can close this tab.",
    )
}

#[must_use]
pub fn expired() -> String {
    notice(
        "Request expired",
        "This request has expired. Return to the app and start again.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view<'a>(
        name: &'a str,
        profiles: &'a [ProfileChoice<'a>],
        ig: &'a [String],
    ) -> ConsentView<'a> {
        ConsentView {
            request_id: "rid",
            csrf: "tok",
            client_name: name,
            client_id: "https://claude.ai/oauth/mcp-oauth-client-metadata",
            client_host: "claude.ai",
            redirect_uri: "https://claude.ai/api/mcp/auth_callback",
            ignored_scopes: ig,
            profiles,
        }
    }

    #[test]
    fn hostile_text_is_escaped_everywhere() {
        let evil = "<script>alert(1)</script>\"'&";
        let profiles = [ProfileChoice {
            name: evil,
            version: 1,
            description: evil,
        }];
        let ig = vec![evil.to_owned()];
        let h = consent(&view(evil, &profiles, &ig));
        assert!(!h.contains("<script"), "{h}");
        assert!(!h.contains("alert(1)</script>"));
        assert!(h.contains("&lt;script&gt;"));
        assert!(!h.contains("value=\"<"));
    }

    #[test]
    fn no_profile_is_preselected_and_form_is_post_to_self() {
        let profiles = [
            ProfileChoice {
                name: "work",
                version: 3,
                description: "Notion and Google",
            },
            ProfileChoice {
                name: "read-only",
                version: 1,
                description: "",
            },
        ];
        let h = consent(&view("Claude", &profiles, &[]));
        assert!(!h.contains("checked"));
        assert_eq!(h.matches("type=\"radio\"").count(), 2);
        assert!(h.contains("value=\"work@3\""));
        assert!(
            h.contains("version 3."),
            "the owner sees which version is being granted"
        );
        assert!(h.contains("method=\"post\" action=\"/authorize/consent\""));
        assert!(h.contains("name=\"csrf\" value=\"tok\""));
        for banned in ["<script", "<img", "<iframe", "<link", "http-equiv"] {
            assert!(!h.contains(banned), "{banned}");
        }
    }

    #[test]
    fn page_shows_the_host_and_redirect() {
        let h = consent(&view("Claude", &[], &[]));
        assert!(h.contains("<strong>claude.ai</strong>"));
        assert!(h.contains("https://claude.ai/api/mcp/auth_callback"));
    }

    #[test]
    fn csp_is_locked_down() {
        for d in [
            "default-src 'none'",
            "img-src 'none'",
            "frame-ancestors 'none'",
            "base-uri 'none'",
        ] {
            assert!(CSP.contains(d));
        }
        assert!(!CSP.contains("script-src"));
        assert!(
            HEADERS
                .iter()
                .any(|(k, v)| *k == "X-Frame-Options" && *v == "DENY")
        );
        assert!(HEADERS.iter().any(|(k, _)| *k == "Cache-Control"));
    }

    #[test]
    fn notices_are_plain() {
        for h in [invalid_request(), already_handled(), expired()] {
            assert!(h.starts_with("<!doctype html>"));
            assert!(!h.contains("<form"));
        }
    }
}
