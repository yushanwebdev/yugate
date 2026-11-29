//! The route inventory (controls C21, C22; endpoints E1 to E15).
//!
//! Every route the Worker serves is listed here with its host and auth class.
//! The adapter dispatches only through [`resolve`], so a route can't exist
//! without an entry, and the inventory test pins each entry's auth class. A
//! misconfigured Cloudflare Access policy therefore fails closed: the Worker
//! still checks the Access JWT itself on every `Access*` route.

/// Which configured hostname a request arrived on. The adapter decides this by
/// comparing the request host to configuration; issuer and resource URLs come
/// from configuration too, never from the `Host` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    /// `<gw>`: MCP, OAuth and consent traffic.
    Gateway,
    /// `admin.<gw>`: the admin app and upstream OAuth callbacks.
    Admin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthClass {
    /// Reachable without Access or a bearer token.
    Public,
    /// Requires a gateway-issued downstream bearer token.
    Bearer,
    /// Behind the consent Access application; the Worker checks the Access
    /// JWT for the consent audience and the owner identity (C22).
    AccessConsent,
    /// Behind the admin Access application; the Worker checks the Access JWT
    /// for the admin audience and the owner identity (C20).
    AccessAdmin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Delete,
    Options,
    Other,
}

impl Method {
    #[must_use]
    pub fn parse(m: &str) -> Self {
        match m {
            "GET" => Self::Get,
            "POST" => Self::Post,
            "DELETE" => Self::Delete,
            "OPTIONS" => Self::Options,
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteId {
    /// E1
    ProtectedResourceMetadata,
    /// E2 (deviation D6)
    ProtectedResourceMetadataRoot,
    /// E3
    AuthorizationServerMetadata,
    /// E4
    Authorize,
    /// E5
    AuthorizeConsent,
    /// E6, E7
    Token,
    /// E8
    Register,
    /// E9
    Revoke,
    /// E10
    McpPost,
    /// E11: always 405, no session ids on either era
    McpGetOrDelete,
    /// E12
    ClientMetadataDocument,
    /// E13
    UpstreamCallback,
    /// E15: the admin SPA shell and assets
    AdminApp,
    /// E15: the admin JSON API
    AdminApi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub id: RouteId,
    pub host: HostKind,
    pub auth: AuthClass,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    Route(Route),
    MethodNotAllowed,
    NotFound,
}

const fn r(id: RouteId, host: HostKind, auth: AuthClass) -> Resolution {
    Resolution::Route(Route { id, host, auth })
}

/// Map a request to a route. CORS preflight (`OPTIONS`) is answered by the
/// adapter per route before auth (C27) and is resolved to the same route.
#[must_use]
pub fn resolve(host: HostKind, method: Method, path: &str) -> Resolution {
    use AuthClass::*;
    use HostKind::*;
    use Method::*;
    use RouteId::*;

    let m = method;
    match (host, path) {
        (Gateway, "/.well-known/oauth-protected-resource/mcp") => {
            only(m, Get, r(ProtectedResourceMetadata, Gateway, Public))
        }
        (Gateway, "/.well-known/oauth-protected-resource") => {
            only(m, Get, r(ProtectedResourceMetadataRoot, Gateway, Public))
        }
        (Gateway, "/.well-known/oauth-authorization-server") => {
            only(m, Get, r(AuthorizationServerMetadata, Gateway, Public))
        }
        (Gateway, "/authorize") => only(m, Get, r(Authorize, Gateway, AccessConsent)),
        (Gateway, "/authorize/consent") => {
            only(m, Post, r(AuthorizeConsent, Gateway, AccessConsent))
        }
        (Gateway, "/token") => only(m, Post, r(Token, Gateway, Public)),
        (Gateway, "/register") => only(m, Post, r(Register, Gateway, Public)),
        (Gateway, "/revoke") => only(m, Post, r(Revoke, Gateway, Public)),
        (Gateway, "/mcp") => match m {
            Post | Options => r(McpPost, Gateway, Bearer),
            Get | Delete => r(McpGetOrDelete, Gateway, Public),
            Other => Resolution::MethodNotAllowed,
        },
        (Gateway, "/oauth/client.json") => only(m, Get, r(ClientMetadataDocument, Gateway, Public)),
        (Admin, p)
            if p.starts_with("/oauth/upstream/callback/")
                && is_connection_id(&p["/oauth/upstream/callback/".len()..]) =>
        {
            only(m, Get, r(UpstreamCallback, Admin, AccessAdmin))
        }
        (Admin, p) if p.starts_with("/api/admin/") => match m {
            Get | Post | Delete => r(AdminApi, Admin, AccessAdmin),
            // No CORS on admin (C41): preflights are refused.
            Options | Other => Resolution::MethodNotAllowed,
        },
        (Admin, p) if p == "/admin" || p.starts_with("/admin/") => {
            only(m, Get, r(AdminApp, Admin, AccessAdmin))
        }
        _ => Resolution::NotFound,
    }
}

fn only(m: Method, allowed: Method, res: Resolution) -> Resolution {
    if m == allowed || (m == Method::Options && allowed != Method::Get) {
        res
    } else if m == Method::Options {
        // Metadata GETs still get CORS preflight answers (C27).
        res
    } else {
        Resolution::MethodNotAllowed
    }
}

/// The one predicate for connection ids: the routes and the stores must agree.
fn is_connection_id(s: &str) -> bool {
    crate::connection::Connection::valid_id(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use AuthClass::*;
    use HostKind::*;
    use Method::*;
    use RouteId::*;

    /// The inventory. Changing a route's auth class means changing this table
    /// in the same commit, which a reviewer sees.
    const INVENTORY: &[(HostKind, Method, &str, RouteId, AuthClass)] = &[
        (
            Gateway,
            Get,
            "/.well-known/oauth-protected-resource/mcp",
            ProtectedResourceMetadata,
            Public,
        ),
        (
            Gateway,
            Get,
            "/.well-known/oauth-protected-resource",
            ProtectedResourceMetadataRoot,
            Public,
        ),
        (
            Gateway,
            Get,
            "/.well-known/oauth-authorization-server",
            AuthorizationServerMetadata,
            Public,
        ),
        (Gateway, Get, "/authorize", Authorize, AccessConsent),
        (
            Gateway,
            Post,
            "/authorize/consent",
            AuthorizeConsent,
            AccessConsent,
        ),
        (Gateway, Post, "/token", Token, Public),
        (Gateway, Post, "/register", Register, Public),
        (Gateway, Post, "/revoke", Revoke, Public),
        (Gateway, Post, "/mcp", McpPost, Bearer),
        (Gateway, Get, "/mcp", McpGetOrDelete, Public),
        (Gateway, Delete, "/mcp", McpGetOrDelete, Public),
        (
            Gateway,
            Get,
            "/oauth/client.json",
            ClientMetadataDocument,
            Public,
        ),
        (
            Admin,
            Get,
            "/oauth/upstream/callback/c-conn01",
            UpstreamCallback,
            AccessAdmin,
        ),
        (Admin, Get, "/admin", AdminApp, AccessAdmin),
        (Admin, Get, "/admin/connections", AdminApp, AccessAdmin),
        (Admin, Get, "/api/admin/profiles", AdminApi, AccessAdmin),
        (Admin, Post, "/api/admin/profiles", AdminApi, AccessAdmin),
    ];

    #[test]
    fn inventory_matches() {
        for &(host, method, path, id, auth) in INVENTORY {
            assert_eq!(
                resolve(host, method, path),
                Resolution::Route(Route { id, host, auth }),
                "{host:?} {method:?} {path}"
            );
        }
    }

    #[test]
    fn hosts_do_not_leak() {
        // Admin paths on the gateway host, and gateway paths on the admin
        // host, do not exist (C21).
        for &(host, method, path, _, _) in INVENTORY {
            let other = if host == Gateway { Admin } else { Gateway };
            assert_eq!(
                resolve(other, method, path),
                Resolution::NotFound,
                "{other:?} {path}"
            );
        }
    }

    #[test]
    fn upstream_callback_is_admin_only_and_strict() {
        assert_eq!(
            resolve(Admin, Get, "/oauth/upstream/callback/"),
            Resolution::NotFound
        );
        assert_eq!(
            resolve(Admin, Get, "/oauth/upstream/callback/a/b"),
            Resolution::NotFound
        );
        assert_eq!(
            resolve(Admin, Get, "/oauth/upstream/callback/..%2F"),
            Resolution::NotFound
        );
    }

    #[test]
    fn wrong_methods() {
        assert_eq!(
            resolve(Gateway, Post, "/authorize"),
            Resolution::MethodNotAllowed
        );
        assert_eq!(
            resolve(Gateway, Get, "/token"),
            Resolution::MethodNotAllowed
        );
        assert_eq!(
            resolve(Admin, Options, "/api/admin/profiles"),
            Resolution::MethodNotAllowed
        );
    }

    #[test]
    fn only_listed_routes_skip_access() {
        // T7/C22: the set of Public and Bearer routes is exactly this list.
        let open: Vec<&str> = INVENTORY
            .iter()
            .filter(|e| matches!(e.4, Public | Bearer))
            .map(|e| e.2)
            .collect();
        for p in &open {
            assert!(
                p.starts_with("/.well-known/")
                    || [
                        "/mcp",
                        "/token",
                        "/register",
                        "/revoke",
                        "/oauth/client.json"
                    ]
                    .contains(p),
                "{p} must not be reachable without Access"
            );
        }
    }

    #[test]
    fn every_generated_connection_id_routes_to_its_callback() {
        use crate::{
            connection::{Auth, Connection},
            policy::Trust,
            rng::TestRng,
        };
        let rng = TestRng::seeded(7);
        for _ in 0..3000 {
            let c = Connection::new(
                &rng,
                "notion",
                "https://mcp.example.com/mcp",
                Trust::Untrusted,
                1000,
                Auth::None,
                vec![],
            )
            .unwrap();
            let path = format!("/oauth/upstream/callback/{}", c.id);
            assert!(
                matches!(resolve(Admin, Get, &path), Resolution::Route(r) if r.id == UpstreamCallback),
                "{path}"
            );
        }
        assert_eq!(
            resolve(Admin, Get, "/oauth/upstream/callback/x"),
            Resolution::NotFound
        );
    }
}
