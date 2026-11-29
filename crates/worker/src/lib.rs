//! Workers adapter. Owns HTTP, D1, Durable Objects, Web Crypto and outbound
//! fetch; delegates every decision to `yugate-core`.
//!
//! The authorization server (E1 to E9) is served through the core router. The
//! MCP endpoint and the admin app are still the classified 501s from
//! [`dispatch`] until their milestones land.

pub mod dispatch;

#[cfg(target_arch = "wasm32")]
mod access;
#[cfg(target_arch = "wasm32")]
mod admin_env;
#[cfg(target_arch = "wasm32")]
mod aead;
#[cfg(target_arch = "wasm32")]
mod d1_kv;
#[cfg(target_arch = "wasm32")]
mod env;
#[cfg(target_arch = "wasm32")]
mod grant_do;
#[cfg(target_arch = "wasm32")]
mod mcp_env;
#[cfg(target_arch = "wasm32")]
mod outbound;
#[cfg(target_arch = "wasm32")]
mod upstream;
#[cfg(target_arch = "wasm32")]
mod webcrypto;

#[cfg(target_arch = "wasm32")]
mod entry {
    use futures::StreamExt;
    use worker::{Context, Env, Request, Response, ResponseBody, Result, event};
    use yugate_core::{
        as_server,
        routes::{HostKind, Method, Resolution, RouteId, resolve},
    };

    use crate::{
        dispatch::{HostConfig, Reply, plan},
        env::WorkerEnv,
    };

    /// A request body larger than this is refused before it is read: every
    /// body the gateway accepts at the authorization and admin endpoints is tiny.
    const MAX_BODY: u64 = 16 * 1024;
    /// `/mcp` takes JSON-RPC requests up to the core's limit.
    const MAX_MCP_BODY: u64 = yugate_core::jsonrpc::MAX_BODY_BYTES as u64;

    fn bare(status: u16) -> Result<Response> {
        Ok(Response::empty()?.with_status(status))
    }

    #[event(fetch)]
    pub async fn fetch(mut req: Request, env: Env, _ctx: Context) -> Result<Response> {
        let cfg = HostConfig {
            gateway: env.var("GATEWAY_HOST")?.to_string(),
            admin: env.var("ADMIN_HOST")?.to_string(),
        };
        let url = req.url()?;
        // Host with port, so a local https test run can use localhost:PORT.
        let host = match (url.host_str(), url.port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_owned(),
            _ => String::new(),
        };
        let method = req.method().to_string();

        // Unknown paths and wrong methods never load configuration or read a body.
        let kind = cfg.classify(&host);
        let route = match (
            kind,
            resolve(
                kind.unwrap_or(HostKind::Gateway),
                Method::parse(&method),
                url.path(),
            ),
        ) {
            (Some(HostKind::Gateway), Resolution::Route(r)) => Some(r),
            (Some(HostKind::Admin), Resolution::Route(r))
                if matches!(r.id, RouteId::AdminApi | RouteId::UpstreamCallback) =>
            {
                Some(r)
            }
            _ => None,
        };
        if let Some(route) = route {
            let max_body = if route.id == RouteId::McpPost {
                MAX_MCP_BODY
            } else {
                MAX_BODY
            };
            let declared: u64 = req
                .headers()
                .get("content-length")?
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            if declared > max_body {
                return bare(413);
            }
            // Read through a cap: a chunked body with no length is cut off too.
            let mut body = Vec::new();
            if matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
                let mut stream = req.stream()?;
                while let Some(chunk) = stream.next().await {
                    let chunk = chunk?;
                    if (body.len() + chunk.len()) as u64 > max_body {
                        return bare(413);
                    }
                    body.extend_from_slice(&chunk);
                }
            }
            let headers: Vec<(String, String)> = req
                .headers()
                .entries()
                .map(|(k, v)| (k.to_ascii_lowercase(), v))
                .collect();
            let wenv = match WorkerEnv::load(
                &env,
                matches!(route.id, RouteId::Authorize | RouteId::AuthorizeConsent),
            )
            .await
            {
                Ok(e) => e,
                Err(e) => {
                    worker::console_error!("configuration error: {e}");
                    return bare(500);
                }
            };
            let creq = as_server::Request {
                method: Method::parse(&method),
                path: url.path(),
                query: url.query().unwrap_or(""),
                headers: &headers,
                body: &body,
            };
            let handled = if route.id == RouteId::McpPost || route.id == RouteId::McpGetOrDelete {
                Some(yugate_core::mcp::handle(&wenv, &creq).await)
            } else if matches!(route.id, RouteId::AdminApi | RouteId::UpstreamCallback) {
                yugate_core::admin::handle(&wenv, &creq).await
            } else {
                as_server::handle(&wenv, &creq).await
            };
            if let Some(r) = handled {
                // `from_body`, not `from_bytes`: the latter adds its own
                // `Content-Type: application/octet-stream`, which would be joined
                // with the one the core sets.
                let mut resp =
                    Response::from_body(ResponseBody::Body(r.body))?.with_status(r.status);
                for (k, v) in &r.headers {
                    resp.headers_mut().append(k, v)?;
                }
                return Ok(resp);
            }
        }
        respond(plan(&cfg, &host, &method, url.path()))
    }

    fn respond(reply: Reply) -> Result<Response> {
        let mut resp = Response::from_json(&reply.body)?.with_status(reply.status);
        let headers = resp.headers_mut();
        for (k, v) in reply.headers {
            headers.set(k, v)?;
        }
        Ok(resp)
    }
}
