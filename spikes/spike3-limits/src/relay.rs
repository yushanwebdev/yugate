//! Upstream relaying: SSE passthrough, large bodies, fan-out.

use futures::{StreamExt, future::join_all};
use serde_json::json;
use worker::*;

use crate::{j, upstream, wasm_memory_bytes};

const STREAM_CAP: usize = 8 * 1024 * 1024;

pub async fn handle(req: Request, env: Env, _ctx: Context, path: &str) -> Result<Response> {
    let url = req.url()?;
    let q = |k: &str, d: &str| url.query_pairs().find(|(a, _)| a == k).map_or(d.to_string(), |(_, v)| v.to_string());
    let base = upstream(&env)?;
    match path {
        // Pass the upstream body to the client untouched: tests the runtime's streaming.
        "/sse-pass" => {
            let target = format!("{base}/sse?events={}&delay={}", q("events", "5"), q("delay", "500"));
            // Propagate the client's abort to the upstream request (needs
            // enable_request_signal and request_signal_passthrough).
            let signal = req.signal();
            Fetch::Request(Request::new(&target, Method::Get)?).send_with_signal(&signal).await
        }
        // Read chunks in Rust and re-emit them: tests that workers-rs does not buffer.
        "/sse-relay" => {
            let target = format!("{base}/sse?events={}&delay={}", q("events", "5"), q("delay", "500"));
            let mut resp = Fetch::Request(Request::new(&target, Method::Get)?).send().await?;
            let stream = resp.stream()?.map(|c| c.map_err(|e| e));
            let mut out = Response::from_stream(stream)?;
            out.headers_mut().set("content-type", "text/event-stream")?;
            out.headers_mut().set("cache-control", "no-store")?;
            Ok(out)
        }
        // Count bytes while streaming, stop at the cap, never hold the body.
        "/big-stream" => {
            let mb = q("mb", "1");
            let mut resp = Fetch::Request(Request::new(&format!("{base}/big?mb={mb}"), Method::Get)?).send().await?;
            let mut s = resp.stream()?;
            let mut total = 0usize;
            let mut capped = false;
            while let Some(chunk) = s.next().await {
                total += chunk?.len();
                if total > STREAM_CAP {
                    capped = true;
                    break;
                }
            }
            j(json!({"bytes_seen": total, "capped": capped, "wasm_memory_bytes": wasm_memory_bytes()}), 200)
        }
        // Buffer the whole body: shows what a naive implementation costs.
        "/big-buffer" => {
            let mb = q("mb", "1");
            let mut resp = Fetch::Request(Request::new(&format!("{base}/big?mb={mb}"), Method::Get)?).send().await?;
            let bytes = resp.bytes().await?;
            j(json!({"bytes": bytes.len(), "wasm_memory_bytes": wasm_memory_bytes()}), 200)
        }
        // Buffer and parse into serde_json::Value: the worst case.
        "/big-parse" => {
            let mb = q("mb", "1");
            let mut resp = Fetch::Request(Request::new(&format!("{base}/big?mb={mb}"), Method::Get)?).send().await?;
            let bytes = resp.bytes().await?;
            let started = Date::now().as_millis();
            let v: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| Error::from(e.to_string()))?;
            let items = v.get("items").and_then(|i| i.as_array()).map_or(0, Vec::len);
            j(json!({"bytes": bytes.len(), "items": items, "parse_ms": Date::now().as_millis() - started, "wasm_memory_bytes": wasm_memory_bytes()}), 200)
        }
        "/fanout" => {
            let n: usize = q("n", "6").parse().unwrap_or(6);
            let ms = q("ms", "300");
            let started = Date::now().as_millis();
            let futs = (0..n).map(|_| {
                let target = format!("{base}/delay?ms={ms}");
                async move {
                    let mut r = Fetch::Request(Request::new(&target, Method::Get)?).send().await?;
                    r.text().await
                }
            });
            let results = join_all(futs).await;
            let ok = results.iter().filter(|r| r.is_ok()).count();
            j(json!({"n": n, "ok": ok, "wall_ms": Date::now().as_millis() - started}), 200)
        }
        _ => j(json!({"error": "not_found"}), 404),
    }
}
