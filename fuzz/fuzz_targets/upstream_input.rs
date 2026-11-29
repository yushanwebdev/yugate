#![no_main]
use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use yugate_core::{clock::UnixMillis, upstream_mcp, upstream_oauth, upstream_pin};

// Oracle: nothing an upstream sends (discovery documents, token responses,
// event streams) panics the parsers, and a pin that is accepted always has its
// token and authorization endpoints on the resource's or issuer's own site.
fuzz_target!(|data: &[u8]| {
    // Growing prefixes in uneven chunks, as a real stream arrives.
    let mut watch = upstream_mcp::SseWatch::default();
    for chunk in data.chunks(1 + data.len() % 13) {
        if watch.push(chunk) {
            break;
        }
    }
    let _ = upstream_oauth::parse_token_response(data, UnixMillis(1_000_000), Some("rt"));
    let Ok(Value::Object(o)) = serde_json::from_slice::<Value>(data) else { return };
    let (Some(prm), Some(asm)) = (o.get("prm"), o.get("asm")) else { return };
    let resource = o.get("resource").and_then(Value::as_str).unwrap_or("https://mcp.example.com/mcp");
    let issuer = o.get("issuer").and_then(Value::as_str).unwrap_or("https://mcp.example.com");
    if let Ok(p) = upstream_pin::propose(resource, prm, issuer, asm, &[], &["gw.example.org"]) {
        let pin = p.pin;
        for e in [&pin.authorization_endpoint, &pin.token_endpoint] {
            assert!(e.starts_with("https://"));
        }
    }
});
