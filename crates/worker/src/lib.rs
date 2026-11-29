//! Workers adapter. Owns HTTP, D1, Durable Objects, Web Crypto and outbound
//! fetch; delegates every decision to `yugate-core`.
//!
//! Skeleton state: requests are classified by host and resolved through the
//! core route inventory. E11 (GET/DELETE /mcp) is answered as specified; every
//! other route answers 501 until its milestone lands.

pub mod dispatch;

#[cfg(target_arch = "wasm32")]
mod entry {
    use worker::{Context, Env, Request, Response, Result, event};

    use crate::dispatch::{HostConfig, Reply, plan};

    #[event(fetch)]
    pub async fn fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
        let cfg = HostConfig {
            gateway: env.var("GATEWAY_HOST")?.to_string(),
            admin: env.var("ADMIN_HOST")?.to_string(),
        };
        let url = req.url()?;
        let host = url.host_str().unwrap_or_default();
        let reply = plan(&cfg, host, req.method().as_ref(), url.path());
        respond(reply)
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
