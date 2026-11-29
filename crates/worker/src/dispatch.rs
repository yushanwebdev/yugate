//! Request classification, kept free of `worker` types so it runs in native
//! tests.

use serde_json::{Value, json};
use yugate_core::routes::{HostKind, Method, Resolution, RouteId, resolve};

#[derive(Debug, Clone)]
pub struct HostConfig {
    pub gateway: String,
    pub admin: String,
}

impl HostConfig {
    /// Exact, case-insensitive comparison against configured hosts. Anything
    /// else (including the workers.dev hostname, which wrangler.toml also
    /// disables) is not served.
    #[must_use]
    pub fn classify(&self, host: &str) -> Option<HostKind> {
        if host.eq_ignore_ascii_case(&self.gateway) {
            Some(HostKind::Gateway)
        } else if host.eq_ignore_ascii_case(&self.admin) {
            Some(HostKind::Admin)
        } else {
            None
        }
    }
}

#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(&'static str, &'static str)>,
    pub body: Value,
}

/// Headers on every response. Consent and admin pages add a stricter CSP
/// when they are implemented (C8, C23).
const BASE_HEADERS: &[(&str, &str)] = &[
    ("Cache-Control", "no-store"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    (
        "Content-Security-Policy",
        "default-src 'none'; frame-ancestors 'none'",
    ),
    ("Referrer-Policy", "no-referrer"),
];

fn reply(status: u16, body: Value, extra: &[(&'static str, &'static str)]) -> Reply {
    let mut headers = BASE_HEADERS.to_vec();
    headers.extend_from_slice(extra);
    Reply {
        status,
        headers,
        body,
    }
}

#[must_use]
pub fn plan(cfg: &HostConfig, host: &str, method: &str, path: &str) -> Reply {
    let Some(kind) = cfg.classify(host) else {
        return reply(404, json!({"error": "not_found"}), &[]);
    };
    match resolve(kind, Method::parse(method), path) {
        Resolution::NotFound => reply(404, json!({"error": "not_found"}), &[]),
        Resolution::MethodNotAllowed => reply(405, json!({"error": "method_not_allowed"}), &[]),
        // E11: no GET stream and no session deletion on either era.
        Resolution::Route(r) if r.id == RouteId::McpGetOrDelete => reply(
            405,
            json!({"error": "method_not_allowed"}),
            &[("Allow", "POST")],
        ),
        Resolution::Route(r) => reply(
            501,
            json!({"error": "not_implemented", "route": format!("{:?}", r.id)}),
            &[],
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> HostConfig {
        HostConfig {
            gateway: "gw.example".into(),
            admin: "admin.gw.example".into(),
        }
    }

    #[test]
    fn unknown_host_is_404() {
        assert_eq!(
            plan(&cfg(), "yugate.someone.workers.dev", "POST", "/mcp").status,
            404
        );
    }

    #[test]
    fn mcp_get_is_405_with_allow() {
        let r = plan(&cfg(), "gw.example", "GET", "/mcp");
        assert_eq!(r.status, 405);
        assert!(r.headers.contains(&("Allow", "POST")));
    }

    #[test]
    fn admin_api_not_on_gateway_host() {
        assert_eq!(
            plan(&cfg(), "gw.example", "GET", "/api/admin/profiles").status,
            404
        );
        assert_eq!(
            plan(&cfg(), "admin.gw.example", "GET", "/api/admin/profiles").status,
            501
        );
    }

    #[test]
    fn every_reply_is_no_store() {
        for (h, m, p) in [
            ("gw.example", "POST", "/mcp"),
            ("x", "GET", "/"),
            ("gw.example", "PUT", "/mcp"),
        ] {
            assert!(
                plan(&cfg(), h, m, p)
                    .headers
                    .contains(&("Cache-Control", "no-store"))
            );
        }
    }
}
