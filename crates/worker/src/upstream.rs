//! A minimal outbound MCP client for `tools/call` (E14, M3 scope).
//!
//! Streamable HTTP, JSON or a single SSE event back, a streamed byte cap, a
//! deadline, and no redirects. Era probing, per-connection credentials and the
//! SSRF policy for creating connections arrive with M4; this milestone talks to
//! connections that need no credential.

use futures::{FutureExt, StreamExt, future::Either, pin_mut};
use serde_json::{Value, json};
use worker::{Delay, Fetch, Headers, Method, Request, RequestInit, RequestRedirect};
use yugate_core::{mcp::UpstreamError, result_policy::HARD_MAX_BYTES};

const DEADLINE_MS: u64 = 10_000;

pub async fn call_tool(url: &str, tool: &str, arguments: &Value) -> Result<Value, UpstreamError> {
    let work = call_inner(url, tool, arguments).fuse();
    let timer = Delay::from(std::time::Duration::from_millis(DEADLINE_MS)).fuse();
    pin_mut!(work, timer);
    match futures::future::select(work, timer).await {
        Either::Left((r, _)) => r,
        Either::Right(_) => Err(UpstreamError::Timeout),
    }
}

/// True once the buffered events hold the response to request 1.
fn sse_has_response(raw: &[u8]) -> bool {
    let end = raw.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    let Ok(text) = std::str::from_utf8(&raw[..end]) else {
        return false;
    };
    text.lines()
        .filter_map(|l| l.strip_prefix("data:"))
        .filter_map(|d| serde_json::from_str::<Value>(d.trim()).ok())
        .any(|v| {
            v.get("id") == Some(&json!(1))
                && (v.get("result").is_some() || v.get("error").is_some())
        })
}

async fn call_inner(url: &str, tool: &str, arguments: &Value) -> Result<Value, UpstreamError> {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": tool, "arguments": arguments}});
    let headers = Headers::new();
    for (k, v) in [
        ("Content-Type", "application/json"),
        ("Accept", "application/json, text/event-stream"),
        ("MCP-Protocol-Version", "2025-11-25"),
    ] {
        headers.set(k, v).map_err(|_| UpstreamError::Unavailable)?;
    }
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_redirect(RequestRedirect::Manual)
        .with_headers(headers)
        .with_body(Some(body.to_string().into()));
    let req = Request::new_with_init(url, &init).map_err(|_| UpstreamError::Unavailable)?;
    let mut resp = Fetch::Request(req)
        .send()
        .await
        .map_err(|_| UpstreamError::Unavailable)?;
    match resp.status_code() {
        200..=299 => {}
        401 | 403 => return Err(UpstreamError::NeedsReauth),
        _ => return Err(UpstreamError::Unavailable),
    }
    let sse = resp
        .headers()
        .get("content-type")
        .ok()
        .flatten()
        .is_some_and(|c| c.starts_with("text/event-stream"));
    let mut stream = resp.stream().map_err(|_| UpstreamError::Unavailable)?;
    let mut raw = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| UpstreamError::Unavailable)?;
        if raw.len() + chunk.len() > HARD_MAX_BYTES {
            return Err(UpstreamError::TooLarge);
        }
        raw.extend_from_slice(&chunk);
        // A server may keep the stream open after answering: stop at the response.
        if sse && chunk.contains(&b'\n') && sse_has_response(&raw) {
            break;
        }
    }
    let text = String::from_utf8(raw).map_err(|_| UpstreamError::Protocol)?;
    let doc: Value = if sse {
        text.lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .filter_map(|d| serde_json::from_str::<Value>(d.trim()).ok())
            .find(|v| {
                v.get("id") == Some(&json!(1))
                    && (v.get("result").is_some() || v.get("error").is_some())
            })
            .ok_or(UpstreamError::Protocol)?
    } else {
        serde_json::from_str(&text).map_err(|_| UpstreamError::Protocol)?
    };
    match doc.get("result") {
        Some(r) if doc.get("error").is_none() => Ok(r.clone()),
        _ => Err(UpstreamError::Protocol),
    }
}
