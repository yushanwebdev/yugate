//! JSON-RPC envelope parsing for `/mcp` (threat T13, control C28).
//!
//! Parsing is strict: a body over the byte cap is refused before any parse,
//! duplicate object keys anywhere are an error (so policy and the upstream
//! cannot see different values), and nesting is capped.

use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

/// Largest request body `/mcp` reads.
pub const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    TooLarge,
    /// Not JSON, duplicate keys or too deep.
    Invalid,
}

struct Strict {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for Strict {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        if self.depth > MAX_DEPTH {
            return Err(de::Error::custom("too deep"));
        }
        d.deserialize_any(StrictVisitor { depth: self.depth })
    }
}

struct StrictVisitor {
    depth: usize,
}

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite"))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = seq.next_element_seed(Strict {
            depth: self.depth + 1,
        })? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            let v = map.next_value_seed(Strict {
                depth: self.depth + 1,
            })?;
            if out.insert(k, v).is_some() {
                return Err(de::Error::custom("duplicate key"));
            }
        }
        Ok(Value::Object(out))
    }
}

/// Parse JSON, refusing oversize bodies, duplicate keys and deep nesting.
pub fn parse_strict(body: &[u8]) -> Result<Value, ParseError> {
    if body.len() > MAX_BODY_BYTES {
        return Err(ParseError::TooLarge);
    }
    let mut de = serde_json::Deserializer::from_slice(body);
    let v = Strict { depth: 0 }
        .deserialize(&mut de)
        .map_err(|_| ParseError::Invalid)?;
    de.end().map_err(|_| ParseError::Invalid)?;
    Ok(v)
}

/// A request or notification. `id` is `None` for a notification.
#[derive(Debug, Clone, PartialEq)]
pub struct Rpc {
    pub id: Option<Value>,
    pub method: String,
    pub params: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeError {
    /// Not an object, wrong `jsonrpc`, missing or non-string `method`, bad `id`, or `params` not an object.
    InvalidRequest,
    /// A JSON-RPC response or batch, which this endpoint does not accept.
    Unsupported,
}

pub fn envelope(v: &Value) -> Result<Rpc, EnvelopeError> {
    let o = match v {
        Value::Array(_) => return Err(EnvelopeError::Unsupported),
        Value::Object(o) => o,
        _ => return Err(EnvelopeError::InvalidRequest),
    };
    if o.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(EnvelopeError::InvalidRequest);
    }
    if o.contains_key("result") || o.contains_key("error") {
        return Err(EnvelopeError::Unsupported);
    }
    let id = match o.get("id") {
        None => None,
        Some(Value::String(_) | Value::Number(_)) => o.get("id").cloned(),
        Some(_) => return Err(EnvelopeError::InvalidRequest),
    };
    let method = o
        .get("method")
        .and_then(Value::as_str)
        .filter(|m| !m.is_empty() && m.len() <= 128)
        .ok_or(EnvelopeError::InvalidRequest)?
        .to_owned();
    let params = match o.get("params") {
        None => Value::Object(Map::new()),
        Some(p @ Value::Object(_)) => p.clone(),
        Some(_) => return Err(EnvelopeError::InvalidRequest),
    };
    Ok(Rpc { id, method, params })
}

pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;
pub const INTERNAL_ERROR: i64 = -32603;
/// Header and body disagree (SEP header validation).
pub const HEADER_MISMATCH: i64 = -32020;
/// Protocol version not supported; `data.supported` lists the versions.
pub const UNSUPPORTED_VERSION: i64 = -32022;

#[must_use]
pub fn error(id: Option<&Value>, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut e = serde_json::json!({"code": code, "message": message});
    if let Some(d) = data {
        e["data"] = d;
    }
    serde_json::json!({"jsonrpc": "2.0", "id": id.cloned().unwrap_or(Value::Null), "error": e})
}

#[must_use]
pub fn result(id: &Value, result: Value) -> Value {
    serde_json::json!({"jsonrpc": "2.0", "id": id, "result": result})
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    #[test]
    fn duplicate_keys_are_rejected_at_any_depth() {
        for bad in [
            r#"{"a":1,"a":2}"#,
            r#"{"x":{"a":1,"b":2,"a":3}}"#,
            r#"{"params":{"name":"echo","name":"admin"}}"#,
            r#"[{"a":1,"a":1}]"#,
            r#"{"a":[{"k":1,"k":2}]}"#,
        ] {
            assert_eq!(
                parse_strict(bad.as_bytes()),
                Err(ParseError::Invalid),
                "{bad}"
            );
        }
        assert_eq!(
            parse_strict(br#"{"a":1,"b":{"a":2}}"#).unwrap(),
            json!({"a":1,"b":{"a":2}})
        );
    }

    #[test]
    fn depth_size_and_trailing_garbage() {
        let deep = format!("{}1{}", "[".repeat(40), "]".repeat(40));
        assert_eq!(parse_strict(deep.as_bytes()), Err(ParseError::Invalid));
        let ok = format!("{}1{}", "[".repeat(30), "]".repeat(30));
        assert!(parse_strict(ok.as_bytes()).is_ok());
        assert_eq!(
            parse_strict(&vec![b' '; MAX_BODY_BYTES + 1]),
            Err(ParseError::TooLarge)
        );
        assert_eq!(parse_strict(b"{} x"), Err(ParseError::Invalid));
        assert_eq!(parse_strict(b""), Err(ParseError::Invalid));
        assert_eq!(parse_strict(b"{\"a\":NaN}"), Err(ParseError::Invalid));
    }

    #[test]
    fn envelope_rules() {
        let ok = envelope(&json!({"jsonrpc":"2.0","id":1,"method":"ping"})).unwrap();
        assert_eq!((ok.id, ok.method.as_str()), (Some(json!(1)), "ping"));
        let note =
            envelope(&json!({"jsonrpc":"2.0","method":"notifications/initialized"})).unwrap();
        assert_eq!(note.id, None);
        assert_eq!(
            envelope(&json!({"jsonrpc":"2.0","id":"a","method":"x","params":{}}))
                .unwrap()
                .id,
            Some(json!("a"))
        );
        for bad in [
            json!({"jsonrpc":"1.0","id":1,"method":"x"}),
            json!({"id":1,"method":"x"}),
            json!({"jsonrpc":"2.0","id":1}),
            json!({"jsonrpc":"2.0","id":1,"method":5}),
            json!({"jsonrpc":"2.0","id":null,"method":"x"}),
            json!({"jsonrpc":"2.0","id":{"a":1},"method":"x"}),
            json!({"jsonrpc":"2.0","id":1,"method":"x","params":[1]}),
            json!({"jsonrpc":"2.0","id":1,"method":""}),
            json!("str"),
            json!(5),
        ] {
            assert_eq!(envelope(&bad), Err(EnvelopeError::InvalidRequest), "{bad}");
        }
        assert_eq!(envelope(&json!([])), Err(EnvelopeError::Unsupported));
        assert_eq!(
            envelope(&json!({"jsonrpc":"2.0","id":1,"result":{}})),
            Err(EnvelopeError::Unsupported)
        );
    }

    #[test]
    fn error_shape() {
        let e = error(Some(&json!(7)), HEADER_MISMATCH, "m", Some(json!({"k":1})));
        assert_eq!(e["id"], 7);
        assert_eq!(e["error"]["code"], -32020);
        assert_eq!(error(None, PARSE_ERROR, "p", None)["id"], Value::Null);
    }

    proptest! {
        #[test]
        fn never_panics_and_accepted_values_have_no_duplicate_keys(b in proptest::collection::vec(any::<u8>(), 0..200)) {
            if let Ok(v) = parse_strict(&b) {
                // Re-serializing and re-parsing is stable.
                let again = parse_strict(v.to_string().as_bytes()).unwrap();
                prop_assert_eq!(v, again);
            }
        }
    }
}
