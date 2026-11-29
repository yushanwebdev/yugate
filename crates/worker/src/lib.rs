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
    use worker::{
        Context, Env, Request, Response, ResponseBody, Result, ScheduleContext, ScheduledEvent,
        event,
    };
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
    /// Admin API bodies (profiles are the largest).
    const MAX_ADMIN_BODY: u64 = 128 * 1024;
    /// `/mcp` takes JSON-RPC requests up to the core's limit.
    const MAX_MCP_BODY: u64 = yugate_core::jsonrpc::MAX_BODY_BYTES as u64;

    fn bare(status: u16) -> Result<Response> {
        Ok(Response::empty()?.with_status(status))
    }

    /// The daily run: purge expired rows, check upstream pins (C39), and move
    /// sealed credentials to the active key (C30).
    #[event(scheduled)]
    pub async fn scheduled(_event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
        use yugate_core::purge::{BATCH, plan};
        let now = yugate_core::clock::Clock::now(&crate::webcrypto::SysClock);
        match env.d1("DB") {
            Ok(db) => {
                for p in plan(now) {
                    let mut deleted = 0u64;
                    // Batches, capped, so one run is bounded even after a flood.
                    for _ in 0..50 {
                        let stmt = db
                            .prepare(p.sql)
                            .bind(&[worker::wasm_bindgen::JsValue::from_f64(p.cutoff_ms as f64)]);
                        let res = match stmt {
                            Ok(s) => s.run().await,
                            Err(e) => Err(e),
                        };
                        match res {
                            Ok(r) => {
                                let n = r.meta().ok().flatten().and_then(|m| m.changes).unwrap_or(0)
                                    as u64;
                                deleted += n;
                                if n < BATCH {
                                    break;
                                }
                            }
                            Err(e) => {
                                worker::console_error!("purge: {} failed: {e}", p.what);
                                break;
                            }
                        }
                    }
                    worker::console_log!("purge: {} deleted {deleted}", p.what);
                }
            }
            Err(e) => worker::console_error!("purge: no database: {e}"),
        }
        match WorkerEnv::load(&env, false).await {
            Ok(wenv) => {
                match yugate_core::admin::check_pins(&wenv).await {
                    Ok(r) => worker::console_log!(
                        "pin check: {} checked, {} suspended, {} pending, {} unreachable",
                        r.checked,
                        r.suspended.len(),
                        r.pending.len(),
                        r.unreachable.len()
                    ),
                    Err(()) => worker::console_error!("pin check: store unavailable"),
                }
                match yugate_core::admin::reseal_all(&wenv).await {
                    Ok(r) => worker::console_log!(
                        "reseal: {} checked, {} on the active key, {} pending {:?}, {} unreadable {:?}",
                        r.checked,
                        r.migrated,
                        r.pending.len(),
                        r.pending,
                        r.unreadable.len(),
                        r.unreadable
                    ),
                    Err(()) => worker::console_error!("reseal: store unavailable"),
                }
            }
            Err(e) => worker::console_error!("scheduled: configuration error: {e}"),
        }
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
        let resolution = resolve(
            kind.unwrap_or(HostKind::Gateway),
            Method::parse(&method),
            url.path(),
        );
        if let (Some(HostKind::Admin), Resolution::Route(r)) = (kind, &resolution)
            && r.id == RouteId::AdminApp
        {
            return serve_app(&req, &env, url.path()).await;
        }
        let route = match (kind, resolution) {
            (Some(HostKind::Gateway), Resolution::Route(r)) => Some(r),
            (Some(HostKind::Admin), Resolution::Route(r))
                if matches!(r.id, RouteId::AdminApi | RouteId::UpstreamCallback) =>
            {
                Some(r)
            }
            _ => None,
        };
        if let Some(route) = route {
            let max_body = match route.id {
                RouteId::McpPost => MAX_MCP_BODY,
                // A profile with the most tools and constraints is tens of KiB.
                RouteId::AdminApi => MAX_ADMIN_BODY,
                _ => MAX_BODY,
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

    /// The admin SPA (E15). The shell and its assets are served only after the
    /// same Access check the API uses (C20); the page runs under a CSP that
    /// allows its own script and style and nothing else (C20).
    async fn serve_app(req: &Request, env: &Env, path: &str) -> Result<Response> {
        use yugate_core::admin::{AppFile, app_file, app_gate};

        // GET only: an OPTIONS or HEAD probe gets no shell.
        if req.method() != worker::Method::Get {
            return bare(405);
        }
        let Some(file) = app_file(path) else {
            return bare(404);
        };
        let headers: Vec<(String, String)> = req
            .headers()
            .entries()
            .map(|(k, v)| (k.to_ascii_lowercase(), v))
            .collect();
        let creq = as_server::Request {
            method: Method::Get,
            path,
            query: "",
            headers: &headers,
            body: &[],
        };
        let wenv = match WorkerEnv::load(env, false).await {
            Ok(e) => e,
            Err(e) => {
                worker::console_error!("configuration error: {e}");
                return bare(500);
            }
        };
        if let Err(r) = app_gate(&wenv, &creq).await {
            return bare(r.status);
        }
        let (asset_path, content_type, cache) = match file {
            AppFile::Shell => ("/".to_owned(), "text/html; charset=utf-8", "no-store"),
            AppFile::Asset(name) => (
                format!("/assets/{name}"),
                match name.rsplit_once('.').map(|(_, e)| e) {
                    Some("js") => "text/javascript; charset=utf-8",
                    Some("css") => "text/css; charset=utf-8",
                    _ => return bare(404),
                },
                "private, max-age=3600",
            ),
        };
        let mut asset = env
            .assets("ASSETS")?
            .fetch(format!("https://assets.invalid{asset_path}"), None)
            .await?;
        if asset.status_code() != 200 {
            return bare(404);
        }
        let bytes = asset.bytes().await?;
        let mut resp = Response::from_bytes(bytes)?;
        let h = resp.headers_mut();
        h.set("Content-Type", content_type)?;
        h.set("Cache-Control", cache)?;
        h.set("X-Content-Type-Options", "nosniff")?;
        h.set("Referrer-Policy", "no-referrer")?;
        h.set("X-Frame-Options", "DENY")?;
        h.set("Cross-Origin-Opener-Policy", "same-origin")?;
        h.set("Cross-Origin-Resource-Policy", "same-origin")?;
        h.set(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; \
             base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
        )?;
        Ok(resp)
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
