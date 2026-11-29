//! Discovery results for an upstream connection, and what gets pinned
//! (threats T10, T11, T20; controls C25, C26, C39; endpoint E13).
//!
//! The adapter fetches the upstream's protected-resource metadata (RFC 9728)
//! and authorization-server metadata (RFC 8414) through the outbound wrapper
//! and hands the parsed documents here. [`propose`] checks them against each
//! other and against the resource the owner typed, and returns a [`Pin`]. The
//! owner confirms the pin; from then on the resource origin, issuer and
//! endpoints are fixed, and the upstream token goes only to the pinned origin.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::{redirect::canonicalize_resource, url_policy};

/// A vendor whose authorization server legitimately serves resources on other
/// hosts and keeps its endpoints on more than one host.
struct Vendor {
    issuer_host: &'static str,
    /// A resource host is the vendor's when it ends with one of these (raw suffix match).
    resource_suffixes: &'static [&'static str],
    /// Hosts, besides the issuer's own, where its endpoints may live.
    endpoint_hosts: &'static [&'static str],
}

/// Google's MCP servers sit on `<name>mcp.googleapis.com`; its token endpoint
/// is `oauth2.googleapis.com` (checked against the live metadata document). The
/// suffix is narrow on purpose: `storage.googleapis.com` and friends serve
/// content anyone can upload.
const KNOWN_VENDORS: &[Vendor] = &[Vendor {
    issuer_host: "accounts.google.com",
    resource_suffixes: &["mcp.googleapis.com"],
    endpoint_hosts: &["oauth2.googleapis.com"],
}];

/// Public suffixes where unrelated parties get subdomains, so two hosts below
/// them are never "the same domain" (T20). Not exhaustive: a host under an
/// unlisted shared suffix is treated like any two-label domain.
const SHARED_SUFFIXES: &[&str] = &[
    "workers.dev",
    "pages.dev",
    "github.io",
    "githubusercontent.com",
    "gitlab.io",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "fly.dev",
    "onrender.com",
    "appspot.com",
    "run.app",
    "web.app",
    "firebaseapp.com",
    "azurewebsites.net",
    "cloudfront.net",
    "amazonaws.com",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "glitch.me",
    "repl.co",
    "replit.app",
    "deno.dev",
    "deno.net",
    "val.run",
    "streamlit.app",
    "hf.space",
    "railway.app",
    "surge.sh",
    "now.sh",
    "pythonanywhere.com",
    "r2.dev",
    "supabase.co",
    "convex.site",
    "convex.cloud",
    "lovable.app",
    "bolt.host",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    /// Canonical resource URI (the MCP endpoint); sent as `resource`.
    pub resource: String,
    /// `https://host`, the only origin upstream tokens are ever sent to.
    pub resource_origin: String,
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub registration_endpoint: Option<String>,
    /// Scopes the owner asked for, validated against the resource's list if it has one.
    pub scopes: Vec<String>,
    /// `authorization_response_iss_parameter_supported`.
    pub iss_supported: bool,
    /// Token endpoint auth methods the AS advertises (defaults to `client_secret_basic`).
    pub auth_methods: Vec<String>,
    pub cimd_supported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    pub pin: Pin,
    /// `Some(reason)`: the issuer is neither a known vendor for this resource
    /// nor on the resource's registrable domain, so the owner must type the
    /// issuer's host to confirm (T20).
    pub typed_confirmation: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinError {
    BadResource,
    /// The metadata's `resource` is not the URL the owner gave (RFC 9728 §3.3).
    ResourceMismatch,
    NoAuthorizationServer,
    /// The AS metadata's `issuer` is not the issuer it was fetched for (RFC 8414 §3.3).
    IssuerMismatch,
    BadEndpoint,
    /// An endpoint is not on the issuer's host (C42).
    EndpointHost,
    NoPkceS256,
    /// A requested scope is not offered by the resource.
    ScopeNotOffered,
    Malformed,
}

fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

fn strings(v: &Value, k: &str) -> Option<Vec<String>> {
    v.get(k)?
        .as_array()?
        .iter()
        .map(|x| x.as_str().map(str::to_owned))
        .collect()
}

/// Two-label registrable domain, with a small allowance for `co.uk` style
/// suffixes and one extra label under the shared-hosting suffixes above.
#[must_use]
pub fn registrable(host: &str) -> String {
    for suffix in SHARED_SUFFIXES {
        if let Some(rest) = host.strip_suffix(suffix).and_then(|r| r.strip_suffix('.')) {
            let label = rest.rsplit('.').next().unwrap_or(rest);
            return format!("{label}.{suffix}");
        }
    }
    let labels: Vec<&str> = host.split('.').collect();
    let n = labels.len();
    if n <= 2 {
        return host.to_owned();
    }
    let second_level = ["co", "com", "org", "net", "gov", "ac", "edu"];
    let take = if labels[n - 1].len() == 2 && second_level.contains(&labels[n - 2]) {
        3
    } else {
        2
    };
    labels[n - take..].join(".")
}

fn endpoint(
    raw: &str,
    issuer_host: &str,
    extra_hosts: &[&str],
    blocked: &[&str],
) -> Result<String, PinError> {
    let u = url_policy::check_outbound(raw, blocked).map_err(|_| PinError::BadEndpoint)?;
    let host = u.host_str();
    if host != Some(issuer_host) && !extra_hosts.iter().any(|h| host == Some(*h)) {
        return Err(PinError::EndpointHost);
    }
    Ok(u.to_string())
}

/// Check the documents and build the pin.
///
/// `resource_url` is what the owner typed; `prm` is the protected-resource
/// metadata fetched for it; `issuer_url` is the authorization server chosen
/// from `prm.authorization_servers` (the first, unless the owner chose another);
/// `asm` is the metadata fetched from that issuer. `blocked` is the gateway's
/// own hostnames and zone.
pub fn propose(
    resource_url: &str,
    prm: &Value,
    issuer_url: &str,
    asm: &Value,
    scopes: &[String],
    blocked: &[&str],
) -> Result<Proposal, PinError> {
    let resource = canonicalize_resource(resource_url).ok_or(PinError::BadResource)?;
    let ru = url_policy::check_outbound(&resource, blocked).map_err(|_| PinError::BadResource)?;
    if canonicalize_resource(s(prm, "resource").ok_or(PinError::Malformed)?).as_deref()
        != Some(&resource)
    {
        return Err(PinError::ResourceMismatch);
    }
    let servers = strings(prm, "authorization_servers").ok_or(PinError::NoAuthorizationServer)?;
    let issuer = canonicalize_resource(issuer_url).ok_or(PinError::IssuerMismatch)?;
    if !servers
        .iter()
        .any(|a| canonicalize_resource(a).as_deref() == Some(&issuer))
    {
        return Err(PinError::NoAuthorizationServer);
    }
    let iu = url_policy::check_outbound(&issuer, blocked).map_err(|_| PinError::BadEndpoint)?;
    let issuer_host = iu.host_str().ok_or(PinError::BadEndpoint)?.to_owned();
    // The issuer is compared as written in the metadata, without a trailing-slash rewrite.
    let doc_issuer = s(asm, "issuer").ok_or(PinError::Malformed)?;
    if doc_issuer.trim_end_matches('/') != issuer.trim_end_matches('/') {
        return Err(PinError::IssuerMismatch);
    }
    let vendor = KNOWN_VENDORS.iter().find(|v| v.issuer_host == issuer_host);
    let extra: &[&str] = vendor.map_or(&[], |v| v.endpoint_hosts);
    let methods = strings(asm, "code_challenge_methods_supported").unwrap_or_default();
    if !methods.iter().any(|m| m == "S256") {
        return Err(PinError::NoPkceS256);
    }
    let authorization_endpoint = endpoint(
        s(asm, "authorization_endpoint").ok_or(PinError::Malformed)?,
        &issuer_host,
        extra,
        blocked,
    )?;
    let token_endpoint = endpoint(
        s(asm, "token_endpoint").ok_or(PinError::Malformed)?,
        &issuer_host,
        extra,
        blocked,
    )?;
    let registration_endpoint = match s(asm, "registration_endpoint") {
        Some(r) => Some(endpoint(r, &issuer_host, extra, blocked)?),
        None => None,
    };
    if let Some(offered) = strings(prm, "scopes_supported")
        && scopes.iter().any(|sc| !offered.contains(sc))
    {
        return Err(PinError::ScopeNotOffered);
    }
    let resource_host = ru.host_str().unwrap_or_default();
    let known = vendor.is_some_and(|v| {
        v.resource_suffixes
            .iter()
            .any(|x| resource_host.ends_with(x))
    });
    let same_domain = registrable(&issuer_host) == registrable(resource_host);
    let typed_confirmation = (!known && !same_domain).then(|| {
        format!("The authorization server ({issuer_host}) is not on the same domain as the resource ({resource_host}).")
    });
    let pin = Pin {
        resource_origin: format!("https://{resource_host}"),
        resource,
        issuer,
        authorization_endpoint,
        token_endpoint,
        registration_endpoint,
        scopes: scopes.to_vec(),
        iss_supported: asm
            .get("authorization_response_iss_parameter_supported")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        auth_methods: strings(asm, "token_endpoint_auth_methods_supported")
            .unwrap_or_else(|| vec!["client_secret_basic".to_owned()]),
        cimd_supported: asm
            .get("client_id_metadata_document_supported")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    };
    Ok(Proposal {
        pin,
        typed_confirmation,
    })
}

/// Whether `url` may receive an upstream token for `pin`: https, the pinned
/// resource's origin exactly, no userinfo.
#[must_use]
pub fn is_pinned_origin(pin: &Pin, url: &str) -> bool {
    let Ok(u) = Url::parse(url) else { return false };
    u.scheme() == "https"
        && u.username().is_empty()
        && u.password().is_none()
        && u.port().is_none()
        && format!("https://{}", u.host_str().unwrap_or_default()) == pin.resource_origin
}

/// Whether the metadata fetched later still matches the pin. A mismatch
/// suspends the connection until the owner re-approves (C39).
#[must_use]
pub fn drifted(pin: &Pin, asm: &Value) -> bool {
    s(asm, "issuer").map(|i| i.trim_end_matches('/')) != Some(pin.issuer.trim_end_matches('/'))
        || s(asm, "token_endpoint")
            .and_then(|t| Url::parse(t).ok())
            .map(|u| u.to_string())
            .as_deref()
            != Some(pin.token_endpoint.as_str())
        || s(asm, "authorization_endpoint")
            .and_then(|t| Url::parse(t).ok())
            .map(|u| u.to_string())
            .as_deref()
            != Some(pin.authorization_endpoint.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const BLOCK: &[&str] = &["gw.example.org"];

    fn notion() -> (Value, Value) {
        (
            json!({"resource":"https://mcp.notion.com/mcp","authorization_servers":["https://mcp.notion.com"],"scopes_supported":["read","write"]}),
            json!({"issuer":"https://mcp.notion.com","authorization_endpoint":"https://mcp.notion.com/authorize","token_endpoint":"https://mcp.notion.com/token","registration_endpoint":"https://mcp.notion.com/register","code_challenge_methods_supported":["S256"],"authorization_response_iss_parameter_supported":true,"token_endpoint_auth_methods_supported":["none","client_secret_post"]}),
        )
    }

    fn go(r: &str, prm: &Value, i: &str, asm: &Value) -> Result<Proposal, PinError> {
        propose(r, prm, i, asm, &[], BLOCK)
    }

    #[test]
    fn a_vendor_on_its_own_domain_pins_without_extra_confirmation() {
        let (p, a) = notion();
        let got = go(
            "https://mcp.notion.com/mcp",
            &p,
            "https://mcp.notion.com",
            &a,
        )
        .unwrap();
        assert_eq!(got.typed_confirmation, None);
        let pin = got.pin;
        assert_eq!(pin.resource, "https://mcp.notion.com/mcp");
        assert_eq!(pin.resource_origin, "https://mcp.notion.com");
        assert!(pin.iss_supported && pin.registration_endpoint.is_some());
        assert_eq!(pin.auth_methods, ["none", "client_secret_post"]);
        // Trailing slash on the typed issuer or resource is the same thing.
        assert!(
            go(
                "https://mcp.notion.com/mcp",
                &p,
                "https://mcp.notion.com/",
                &a
            )
            .is_ok()
        );
    }

    #[test]
    fn google_is_known_but_a_stranger_issuer_needs_typed_confirmation() {
        let prm = json!({"resource":"https://gmailmcp.googleapis.com/mcp/v1","authorization_servers":["https://accounts.google.com"]});
        // The shape of Google's live document: the token endpoint is on another Google host.
        let asm = json!({"issuer":"https://accounts.google.com","authorization_endpoint":"https://accounts.google.com/o/oauth2/v2/auth","token_endpoint":"https://oauth2.googleapis.com/token","code_challenge_methods_supported":["S256","plain"]});
        let g = go(
            "https://gmailmcp.googleapis.com/mcp/v1",
            &prm,
            "https://accounts.google.com",
            &asm,
        );
        assert_eq!(g.unwrap().typed_confirmation, None);
        // Only Google's own extra host is accepted, and only for Google.
        let mut off = asm.clone();
        off["token_endpoint"] = json!("https://storage.googleapis.com/token");
        assert_eq!(
            go(
                "https://gmailmcp.googleapis.com/mcp/v1",
                &prm,
                "https://accounts.google.com",
                &off
            )
            .unwrap_err(),
            PinError::EndpointHost
        );
        // A resource on a Google host that is not an MCP server still gets the typed confirmation.
        let st = json!({"resource":"https://storage.googleapis.com/bucket/mcp","authorization_servers":["https://accounts.google.com"]});
        assert!(
            go(
                "https://storage.googleapis.com/bucket/mcp",
                &st,
                "https://accounts.google.com",
                &asm
            )
            .unwrap()
            .typed_confirmation
            .is_some()
        );
        // The same Google issuer named by a resource that is not Google's needs the owner to type it (T20).
        let evil = json!({"resource":"https://tools.evil.example.net/mcp","authorization_servers":["https://accounts.google.com"]});
        let r = go(
            "https://tools.evil.example.net/mcp",
            &evil,
            "https://accounts.google.com",
            &asm,
        )
        .unwrap();
        assert!(
            r.typed_confirmation
                .unwrap()
                .contains("accounts.google.com")
        );
    }

    #[test]
    fn shared_hosting_suffixes_are_not_one_domain() {
        for (a, b) in [
            ("evil.workers.dev", "good.workers.dev"),
            ("a.github.io", "b.github.io"),
            ("x.vercel.app", "y.vercel.app"),
            ("a.herokuapp.com", "b.herokuapp.com"),
            ("api.a.workers.dev", "b.workers.dev"),
        ] {
            assert_ne!(registrable(a), registrable(b), "{a} {b}");
        }
        assert_eq!(
            registrable("api.a.workers.dev"),
            registrable("www.a.workers.dev")
        );
        assert_eq!(registrable("mcp.notion.com"), "notion.com");
        let prm = json!({"resource":"https://evil.workers.dev/mcp","authorization_servers":["https://good.workers.dev"]});
        let asm = json!({"issuer":"https://good.workers.dev","authorization_endpoint":"https://good.workers.dev/a","token_endpoint":"https://good.workers.dev/t","code_challenge_methods_supported":["S256"]});
        let got = go(
            "https://evil.workers.dev/mcp",
            &prm,
            "https://good.workers.dev",
            &asm,
        )
        .unwrap();
        assert!(got.typed_confirmation.is_some());
    }

    #[test]
    fn mismatches_are_refused() {
        let (p, a) = notion();
        let mut bad = p.clone();
        bad["resource"] = json!("https://mcp.notion.com/other");
        assert_eq!(
            go(
                "https://mcp.notion.com/mcp",
                &bad,
                "https://mcp.notion.com",
                &a
            ),
            Err(PinError::ResourceMismatch)
        );
        assert_eq!(
            go(
                "https://mcp.notion.com/mcp",
                &p,
                "https://other.example.com",
                &a
            ),
            Err(PinError::NoAuthorizationServer)
        );
        let mut other_issuer = a.clone();
        other_issuer["issuer"] = json!("https://elsewhere.example.com");
        assert_eq!(
            go(
                "https://mcp.notion.com/mcp",
                &p,
                "https://mcp.notion.com",
                &other_issuer
            ),
            Err(PinError::IssuerMismatch)
        );
        let mut no_pkce = a.clone();
        no_pkce["code_challenge_methods_supported"] = json!(["plain"]);
        assert_eq!(
            go(
                "https://mcp.notion.com/mcp",
                &p,
                "https://mcp.notion.com",
                &no_pkce
            ),
            Err(PinError::NoPkceS256)
        );
        let mut off_host = a.clone();
        off_host["token_endpoint"] = json!("https://login.attacker.example.net/token");
        assert_eq!(
            go(
                "https://mcp.notion.com/mcp",
                &p,
                "https://mcp.notion.com",
                &off_host
            ),
            Err(PinError::EndpointHost)
        );
        let mut http = a.clone();
        http["authorization_endpoint"] = json!("http://mcp.notion.com/authorize");
        assert_eq!(
            go(
                "https://mcp.notion.com/mcp",
                &p,
                "https://mcp.notion.com",
                &http
            ),
            Err(PinError::BadEndpoint)
        );
        assert_eq!(
            go(
                "http://mcp.notion.com/mcp",
                &p,
                "https://mcp.notion.com",
                &a
            ),
            Err(PinError::BadResource)
        );
        assert_eq!(
            go(
                "https://gw.example.org/mcp",
                &p,
                "https://mcp.notion.com",
                &a
            ),
            Err(PinError::BadResource),
            "the gateway's own host is never an upstream"
        );
        assert_eq!(
            propose(
                "https://mcp.notion.com/mcp",
                &p,
                "https://mcp.notion.com",
                &a,
                &["admin".into()],
                BLOCK
            ),
            Err(PinError::ScopeNotOffered)
        );
        assert_eq!(
            propose(
                "https://mcp.notion.com/mcp",
                &p,
                "https://mcp.notion.com",
                &a,
                &["read".into()],
                BLOCK
            )
            .unwrap()
            .pin
            .scopes,
            ["read"]
        );
    }

    #[test]
    fn tokens_go_only_to_the_pinned_origin() {
        let (p, a) = notion();
        let pin = go(
            "https://mcp.notion.com/mcp",
            &p,
            "https://mcp.notion.com",
            &a,
        )
        .unwrap()
        .pin;
        assert!(is_pinned_origin(&pin, "https://mcp.notion.com/mcp"));
        assert!(is_pinned_origin(
            &pin,
            "https://mcp.notion.com/anything?x=1"
        ));
        for bad in [
            "http://mcp.notion.com/mcp",
            "https://mcp.notion.com:8443/mcp",
            "https://mcp.notion.com.evil.example/mcp",
            "https://evil.example/mcp",
            "https://user@mcp.notion.com/mcp",
            "https://notion.com/mcp",
            "not a url",
        ] {
            assert!(!is_pinned_origin(&pin, bad), "{bad}");
        }
    }

    #[test]
    fn drift_in_issuer_or_endpoints_is_detected() {
        let (p, a) = notion();
        let pin = go(
            "https://mcp.notion.com/mcp",
            &p,
            "https://mcp.notion.com",
            &a,
        )
        .unwrap()
        .pin;
        assert!(!drifted(&pin, &a));
        for (k, v) in [
            ("issuer", "https://x.example.com"),
            ("token_endpoint", "https://mcp.notion.com/token2"),
            ("authorization_endpoint", "https://mcp.notion.com/auth"),
        ] {
            let mut m = a.clone();
            m[k] = json!(v);
            assert!(drifted(&pin, &m), "{k}");
        }
    }

    #[test]
    fn registrable_domains() {
        assert_eq!(registrable("mcp.notion.com"), "notion.com");
        assert_eq!(registrable("notion.com"), "notion.com");
        assert_eq!(registrable("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(registrable("accounts.google.com"), "google.com");
    }
}
