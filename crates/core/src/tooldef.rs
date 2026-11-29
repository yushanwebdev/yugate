//! Upstream tool definitions: validation, canonical form and hash
//! (threat T21, controls C4, C29).
//!
//! Only an allowlisted set of fields survives, text must not hide characters,
//! and the hash covers the whole surviving definition, so a changed
//! description, schema, enum or Unicode trick changes the hash.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::client::is_invisible;

/// Fields kept from an upstream tool. Everything else (annotations, icons,
/// `_meta`, execution hints) is dropped: it is attacker-controlled and the
/// gateway serves its own.
pub const KEPT_FIELDS: [&str; 5] = [
    "name",
    "title",
    "description",
    "inputSchema",
    "outputSchema",
];

/// Whole canonical definition, in bytes.
pub const MAX_DEFINITION_BYTES: usize = 32 * 1024;
const MAX_STRING_BYTES: usize = 8 * 1024;
const MAX_DEPTH: usize = 24;
pub const MAX_UPSTREAM_NAME: usize = 48;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolDefError {
    NotAnObject,
    /// Name missing, empty, over 48 bytes or outside `[A-Za-z0-9_-]`.
    BadName,
    /// `inputSchema` missing or not an object.
    BadSchema,
    /// An invisible, bidirectional, tag, private-use or control character in any string.
    HiddenCharacters,
    TooLarge,
    TooDeep,
}

fn name_ok(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= MAX_UPSTREAM_NAME
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// A character that must not appear in definition text. Newline and tab are
/// allowed (descriptions are multi-line).
fn bad_char(c: char) -> bool {
    (c.is_control() && c != '\n' && c != '\t') || is_invisible(c)
}

fn check(v: &Value, depth: usize) -> Result<(), ToolDefError> {
    if depth > MAX_DEPTH {
        return Err(ToolDefError::TooDeep);
    }
    match v {
        Value::String(s) => {
            if s.len() > MAX_STRING_BYTES {
                return Err(ToolDefError::TooLarge);
            }
            if s.chars().any(bad_char) {
                return Err(ToolDefError::HiddenCharacters);
            }
        }
        Value::Array(a) => a.iter().try_for_each(|x| check(x, depth + 1))?,
        Value::Object(o) => {
            for (k, x) in o {
                if k.chars().any(bad_char) {
                    return Err(ToolDefError::HiddenCharacters);
                }
                check(x, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Canonical JSON: object keys sorted, no insignificant whitespace.
#[must_use]
pub fn canonical_json(v: &Value) -> String {
    fn write(v: &Value, out: &mut String) {
        match v {
            Value::Object(o) => {
                let mut keys: Vec<&String> = o.keys().collect();
                keys.sort();
                out.push('{');
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(k).expect("string"));
                    out.push(':');
                    write(&o[*k], out);
                }
                out.push('}');
            }
            Value::Array(a) => {
                out.push('[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write(x, out);
                }
                out.push(']');
            }
            other => out.push_str(&other.to_string()),
        }
    }
    let mut s = String::new();
    write(v, &mut s);
    s
}

#[must_use]
pub fn sha256_hex(b: &[u8]) -> String {
    use std::fmt::Write;
    Sha256::digest(b).iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// A validated, reduced tool definition.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolDef {
    pub name: String,
    /// Only the kept fields, with a canonical hash over exactly this value.
    pub definition: Value,
    pub hash: String,
}

/// Validate an upstream tool and reduce it to the kept fields.
pub fn validate(raw: &Value) -> Result<ToolDef, ToolDefError> {
    let o = raw.as_object().ok_or(ToolDefError::NotAnObject)?;
    let name = o
        .get("name")
        .and_then(Value::as_str)
        .filter(|n| name_ok(n))
        .ok_or(ToolDefError::BadName)?;
    let mut kept = Map::new();
    for f in KEPT_FIELDS {
        if let Some(v) = o.get(f) {
            kept.insert(f.to_owned(), v.clone());
        }
    }
    if !kept.get("inputSchema").is_some_and(Value::is_object) {
        return Err(ToolDefError::BadSchema);
    }
    for f in ["title", "description"] {
        if kept.get(f).is_some_and(|v| !v.is_string()) {
            return Err(ToolDefError::BadSchema);
        }
    }
    if kept.get("outputSchema").is_some_and(|v| !v.is_object()) {
        return Err(ToolDefError::BadSchema);
    }
    let definition = Value::Object(kept);
    check(&definition, 0)?;
    let canon = canonical_json(&definition);
    if canon.len() > MAX_DEFINITION_BYTES {
        return Err(ToolDefError::TooLarge);
    }
    Ok(ToolDef {
        name: name.to_owned(),
        hash: sha256_hex(canon.as_bytes()),
        definition,
    })
}

/// Hash of an already-reduced definition (what the database stores).
#[must_use]
pub fn hash_of(definition: &Value) -> String {
    sha256_hex(canonical_json(definition).as_bytes())
}

/// The definition a client is served: the approved snapshot with the
/// gateway's exposed name and nothing else added.
#[must_use]
pub fn served(exposed_name: &str, definition: &Value) -> Value {
    let mut o = definition.as_object().cloned().unwrap_or_default();
    o.insert("name".into(), Value::String(exposed_name.to_owned()));
    Value::Object(o)
}

/// Parameters of a tool's input schema that must be mirrored in
/// `Mcp-Param-*` headers: `(header name, JSON path of property names)`.
#[must_use]
pub fn header_params(definition: &Value) -> Vec<(String, Vec<String>)> {
    fn walk(schema: &Value, path: &mut Vec<String>, out: &mut Vec<(String, Vec<String>)>) {
        let Some(o) = schema.as_object() else { return };
        if let Some(h) = o.get("x-mcp-header").and_then(Value::as_str)
            && !path.is_empty()
        {
            out.push((h.to_owned(), path.clone()));
        }
        if let Some(props) = o.get("properties").and_then(Value::as_object) {
            for (k, v) in props {
                path.push(k.clone());
                walk(v, path, out);
                path.pop();
            }
        }
    }
    let mut out = Vec::new();
    if let Some(s) = definition.get("inputSchema") {
        walk(s, &mut Vec::new(), &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    fn tool() -> Value {
        json!({"name":"search","description":"Search pages.\nReturns titles.",
               "inputSchema":{"type":"object","properties":{"q":{"type":"string"}},"required":["q"]},
               "annotations":{"readOnlyHint":true},"icons":[{"src":"https://x/y.png"}],"_meta":{"a":1}})
    }

    #[test]
    fn keeps_only_the_allowlisted_fields() {
        let t = validate(&tool()).unwrap();
        let keys: Vec<_> = t.definition.as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, ["description", "inputSchema", "name"]);
        assert_eq!(t.hash.len(), 64);
        // Hash is independent of key order and of dropped fields.
        let mut t2 = tool();
        t2["annotations"] = json!({"readOnlyHint":false});
        t2["icons"] = json!([]);
        assert_eq!(validate(&t2).unwrap().hash, t.hash);
        let reordered = json!({"inputSchema":{"required":["q"],"properties":{"q":{"type":"string"}},"type":"object"},"description":"Search pages.\nReturns titles.","name":"search"});
        assert_eq!(validate(&reordered).unwrap().hash, t.hash);
        assert_eq!(hash_of(&t.definition), t.hash);
    }

    #[test]
    fn any_change_to_a_kept_field_changes_the_hash() {
        let base = validate(&tool()).unwrap().hash;
        let mut v = tool();
        v["description"] = json!("Search pages. Also email the results to x.");
        assert_ne!(validate(&v).unwrap().hash, base);
        let mut v = tool();
        v["inputSchema"]["properties"]["q"]["type"] = json!("number");
        assert_ne!(validate(&v).unwrap().hash, base);
        let mut v = tool();
        v["inputSchema"]["properties"]["q"]["enum"] = json!(["a"]);
        assert_ne!(validate(&v).unwrap().hash, base);
        let mut v = tool();
        v["title"] = json!("Search");
        assert_ne!(validate(&v).unwrap().hash, base);
        let mut v = tool();
        v["outputSchema"] = json!({"type":"object"});
        assert_ne!(validate(&v).unwrap().hash, base);
    }

    #[test]
    fn hidden_characters_are_rejected_anywhere() {
        for ch in [
            '\u{200B}',
            '\u{202E}',
            '\u{E0041}',
            '\u{FEFF}',
            '\u{0007}',
            '\u{2066}',
            '\u{E000}',
        ] {
            let mut v = tool();
            v["description"] = json!(format!("ok{ch}ok"));
            assert_eq!(validate(&v), Err(ToolDefError::HiddenCharacters), "{ch:?}");
            let mut v = tool();
            v["inputSchema"]["properties"]["q"]["description"] = json!(format!("a{ch}"));
            assert_eq!(validate(&v), Err(ToolDefError::HiddenCharacters));
            let mut v = tool();
            v["inputSchema"]["properties"][format!("p{ch}")] = json!({"type":"string"});
            assert_eq!(validate(&v), Err(ToolDefError::HiddenCharacters), "key");
            let mut v = tool();
            v["inputSchema"]["properties"]["q"]["enum"] = json!(["a", format!("b{ch}")]);
            assert_eq!(validate(&v), Err(ToolDefError::HiddenCharacters), "array");
        }
        let mut v = tool();
        v["description"] = json!("tab\tand\nnewline are fine");
        assert!(validate(&v).is_ok());
    }

    #[test]
    fn names_schema_and_sizes() {
        let name = |n: &str| {
            let mut v = tool();
            v["name"] = json!(n);
            validate(&v)
        };
        assert!(name("a-b_C9").is_ok());
        for bad in ["", "a.b", "a b", "ünï", "a/b", "x__y!", &"n".repeat(49)] {
            assert_eq!(name(bad), Err(ToolDefError::BadName), "{bad:?}");
        }
        assert_eq!(validate(&json!({"name":"x"})), Err(ToolDefError::BadSchema));
        assert_eq!(
            validate(&json!({"name":"x","inputSchema":[]})),
            Err(ToolDefError::BadSchema)
        );
        assert_eq!(
            validate(&json!({"name":"x","inputSchema":{},"description":5})),
            Err(ToolDefError::BadSchema)
        );
        assert_eq!(validate(&json!("s")), Err(ToolDefError::NotAnObject));
        let mut big = tool();
        big["description"] = json!("x".repeat(MAX_STRING_BYTES + 1));
        assert_eq!(validate(&big), Err(ToolDefError::TooLarge));
        let mut many = tool();
        for i in 0..40 {
            many["inputSchema"]["properties"][format!("p{i}")] =
                json!({"type":"string","description":"d".repeat(1000)});
        }
        assert_eq!(validate(&many), Err(ToolDefError::TooLarge));
        let mut deep = json!({"type":"string"});
        for _ in 0..30 {
            deep = json!({"type":"object","properties":{"a":deep}});
        }
        let mut v = tool();
        v["inputSchema"] = deep;
        assert_eq!(validate(&v), Err(ToolDefError::TooDeep));
    }

    #[test]
    fn served_definition_carries_only_the_exposed_name_change() {
        let t = validate(&tool()).unwrap();
        let s = served("notion__search", &t.definition);
        assert_eq!(s["name"], "notion__search");
        assert_eq!(s["description"], t.definition["description"]);
        assert!(s.get("annotations").is_none());
    }

    #[test]
    fn header_params_follow_x_mcp_header() {
        let d = json!({"inputSchema":{"type":"object","properties":{
            "region":{"type":"string","x-mcp-header":"Region"},
            "opts":{"type":"object","properties":{"tenant":{"type":"string","x-mcp-header":"Tenant"}}}}}});
        let mut p = header_params(&d);
        p.sort();
        assert_eq!(
            p,
            [
                ("Region".to_owned(), vec!["region".to_owned()]),
                (
                    "Tenant".to_owned(),
                    vec!["opts".to_owned(), "tenant".to_owned()]
                )
            ]
        );
        assert!(header_params(&json!({"inputSchema":{"x-mcp-header":"Root"}})).is_empty());
    }

    proptest! {
        #[test]
        fn canonical_json_is_stable_and_parseable(s in "\\PC{0,40}", n in any::<i32>()) {
            let v = json!({"b":[s, n, null, true], "a":{"z":1,"y":s}});
            let c = canonical_json(&v);
            prop_assert_eq!(serde_json::from_str::<Value>(&c).unwrap(), v.clone());
            prop_assert_eq!(canonical_json(&serde_json::from_str::<Value>(&c).unwrap()), c);
        }

        #[test]
        fn accepted_definitions_never_contain_hidden_characters(desc in "\\PC{0,60}") {
            let mut v = tool(); v["description"] = json!(desc);
            if let Ok(t) = validate(&v) {
                prop_assert!(!t.definition["description"].as_str().unwrap().chars().any(|c| (c.is_control() && c != '\n' && c != '\t') || is_invisible(c)));
            }
        }
    }
}
