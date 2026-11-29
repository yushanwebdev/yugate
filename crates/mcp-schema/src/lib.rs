//! MCP wire types for protocol revision 2026-07-28.
//!
//! Everything in [`generated`] comes from `schema/2026-07-28/schema.json` via
//! `cargo xtask codegen`. Do not edit it by hand; CI fails if it drifts from
//! the pinned schema.

// Skipped by rustfmt so `cargo fmt --check` and `cargo xtask codegen --check`
// agree on the file's bytes.
#[rustfmt::skip]
#[allow(
    clippy::all,
    clippy::pedantic,
    missing_docs,
    rustdoc::all,
    unused_imports,
    irrefutable_let_patterns
)]
pub mod generated;

pub use generated::*;

/// The protocol revision these types describe.
pub const PROTOCOL_VERSION: &str = "2026-07-28";

/// SHA-256 of the schema.json the types were generated from.
pub const SCHEMA_SHA256: &str = include_str!("../../../schema/2026-07-28/schema.sha256");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_round_trips() {
        let json = serde_json::json!({
            "name": "echo",
            "description": "Echo the input",
            "inputSchema": { "type": "object", "properties": { "text": { "type": "string" } } }
        });
        let tool: Tool = serde_json::from_value(json.clone()).expect("parse Tool");
        assert_eq!(tool.name, "echo");
        let back = serde_json::to_value(&tool).expect("serialize Tool");
        assert_eq!(back["name"], json["name"]);
        assert_eq!(back["inputSchema"]["type"], "object");
    }

    #[test]
    fn jsonrpc_request_parses() {
        let json = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        });
        let req: JsonrpcRequest = serde_json::from_value(json).expect("parse request");
        assert_eq!(req.method, "tools/list");
    }

    #[test]
    fn pinned_hash_is_well_formed() {
        let h = SCHEMA_SHA256.trim();
        assert_eq!(h.len(), 64);
        assert!(h.bytes().all(|b| b.is_ascii_hexdigit()));
    }
}
