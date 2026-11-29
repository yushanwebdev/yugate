//! The audit trail for tool calls (threat T17, control C34).
//!
//! Two records per forwarded call: an *intent* written before the upstream
//! call (so a call that never returns still leaves a trace) and a *result*
//! written after. A denied call writes one result record. Records hold
//! identifiers, sizes and digests, never argument or result content.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{clock::UnixMillis, tooldef};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Intent,
    Result,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum Outcome {
    /// The upstream returned a result.
    Ok,
    /// The upstream returned a result flagged as an error.
    ToolError,
    /// The gateway refused before calling upstream (`unknown_tool`, `quarantined`, `constraint`, ...).
    Denied(String),
    /// The upstream could not be reached or failed (`timeout`, `unavailable`, `needs_reauth`, ...).
    UpstreamFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub call_id: String,
    pub phase: Phase,
    pub at: UnixMillis,
    pub grant: String,
    pub client_id: String,
    pub profile: String,
    pub profile_version: u32,
    /// The name the client used.
    pub tool: String,
    pub connection_id: Option<String>,
    pub args_bytes: usize,
    pub args_digest: String,
    pub outcome: Option<Outcome>,
    pub result_bytes: Option<usize>,
    pub result_digest: Option<String>,
}

/// A caller-supplied tool name, cut to a length the audit table can hold.
#[must_use]
pub fn bounded_name(name: &str) -> String {
    const MAX: usize = 128;
    let mut end = name.len().min(MAX);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    name[..end].to_owned()
}

/// Size and digest of a JSON value in canonical form.
#[must_use]
pub fn digest(v: &Value) -> (usize, String) {
    let c = tooldef::canonical_json(v);
    (c.len(), tooldef::sha256_hex(c.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn digest_ignores_key_order_and_never_embeds_content() {
        let (n1, d1) = digest(&json!({"a": 1, "b": {"x": "secret"}}));
        let (n2, d2) = digest(&json!({"b": {"x": "secret"}, "a": 1}));
        assert_eq!((n1, &d1), (n2, &d2));
        assert_eq!(d1.len(), 64);
        assert!(!d1.contains("secret"));
        assert_ne!(digest(&json!({"a": 2})).1, d1);
    }

    #[test]
    fn records_serialize_without_content_fields() {
        let r = AuditRecord {
            call_id: "c1".into(),
            phase: Phase::Result,
            at: UnixMillis(5),
            grant: "g".into(),
            client_id: "cl".into(),
            profile: "work".into(),
            profile_version: 2,
            tool: "notion__search".into(),
            connection_id: Some("conn".into()),
            args_bytes: 10,
            args_digest: "d".into(),
            outcome: Some(Outcome::Denied("constraint".into())),
            result_bytes: None,
            result_digest: None,
        };
        let s = serde_json::to_string(&r).unwrap();
        assert!(s.contains(r#""kind":"denied""#));
        assert_eq!(serde_json::from_str::<AuditRecord>(&s).unwrap(), r);
        for k in ["arguments", "content", "text"] {
            assert!(!s.contains(&format!("\"{k}\"")), "{k}");
        }
    }
}
