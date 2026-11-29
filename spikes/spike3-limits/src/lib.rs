//! Spike 3 prototype of the gateway's risky paths on workers-rs.
//!
//! Routes (all GET unless noted) answer one question each; scripts/run.mjs
//! drives them and writes results/*.json.
//!
//!   /grant/*      refresh-token family inside one Durable Object
//!   /conn/*       upstream token refresh single-flight, crash recovery
//!   /d1/*         single-use code redemption by one conditional UPDATE
//!   /sse-relay    SSE through a Rust stream; /sse-pass through the runtime
//!   /big-*        large upstream bodies: streamed with a cap vs buffered
//!   /fanout       N parallel upstream fetches
//!   /panic, /ok   one panic must not take down other requests

mod conn;
mod d1;
mod grant;
mod relay;

use serde_json::json;
use worker::*;

pub(crate) fn upstream(env: &Env) -> Result<String> {
    Ok(env.var("UPSTREAM")?.to_string())
}

pub(crate) fn j(v: serde_json::Value, status: u16) -> Result<Response> {
    Ok(Response::from_json(&v)?.with_status(status))
}

/// Peak linear memory of this isolate's Wasm instance, in bytes.
pub(crate) fn wasm_memory_bytes() -> usize {
    core::arch::wasm32::memory_size(0) * 65536
}

#[event(fetch)]
pub async fn fetch(req: Request, env: Env, ctx: Context) -> Result<Response> {
    let url = req.url()?;
    let path = url.path().to_string();
    match path.as_str() {
        p if p.starts_with("/grant/") => {
            let id = url.query_pairs().find(|(k, _)| k == "id").map_or("g".into(), |(_, v)| v.to_string());
            env.durable_object("GRANT")?.id_from_name(&id)?.get_stub()?.fetch_with_request(req).await
        }
        p if p.starts_with("/conn/") => {
            let id = url.query_pairs().find(|(k, _)| k == "id").map_or("c".into(), |(_, v)| v.to_string());
            env.durable_object("CONN")?.id_from_name(&id)?.get_stub()?.fetch_with_request(req).await
        }
        p if p.starts_with("/d1/") => d1::handle(req, env, &path).await,
        "/sse-relay" | "/sse-pass" | "/big-stream" | "/big-buffer" | "/big-parse" | "/fanout" => {
            relay::handle(req, env, ctx, &path).await
        }
        "/panic" => panic!("spike3: deliberate panic"),
        "/ok" => j(json!({"ok": true, "wasm_memory_bytes": wasm_memory_bytes()}), 200),
        _ => j(json!({"error": "not_found"}), 404),
    }
}
