//! What reaches the model from an upstream result (threat T22, control C37).
//!
//! The default is text only. Everything else is stripped unless the binding
//! allows it, annotations and `_meta` are always dropped, text is cleaned and
//! size-capped, and markdown links and images can be defanged for profiles
//! that touch private data.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::client::is_invisible;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ResultPolicy {
    pub allow_images: bool,
    pub allow_audio: bool,
    pub allow_resource_links: bool,
    pub allow_embedded_resources: bool,
    pub allow_structured_content: bool,
    /// Rewrite links and images so they are neither clickable nor fetched.
    pub defang: bool,
    /// Cap for the whole result's text, in bytes.
    pub max_text_bytes: usize,
}

impl Default for ResultPolicy {
    fn default() -> Self {
        Self {
            allow_images: false,
            allow_audio: false,
            allow_resource_links: false,
            allow_embedded_resources: false,
            allow_structured_content: false,
            defang: true,
            max_text_bytes: 64 * 1024,
        }
    }
}

/// Hard ceiling regardless of policy (DD5: 1 MB result).
pub const HARD_MAX_BYTES: usize = 1024 * 1024;
const MAX_BLOCKS: usize = 64;
const MAX_MEDIA_BYTES: usize = 512 * 1024;

fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| !(c.is_control() && *c != '\n' && *c != '\t') && !is_invisible(*c))
        .collect()
}

/// Make links inert: `[t](u)` becomes `t (u')`, `![a](u)` becomes
/// `[image removed: a]`, and URL schemes become `hxxp`/`hxxps`.
#[must_use]
pub fn defang(s: &str) -> String {
    let bytes: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        let image = bytes[i] == '!' && bytes.get(i + 1) == Some(&'[');
        if bytes[i] == '[' || image {
            let start = if image { i + 1 } else { i };
            if let Some(close) = find(&bytes, start + 1, ']')
                && bytes.get(close + 1) == Some(&'(')
                && let Some(end) = find(&bytes, close + 2, ')')
            {
                let text: String = bytes[start + 1..close].iter().collect();
                let url: String = bytes[close + 2..end].iter().collect();
                if image {
                    out.push_str(&format!("[image removed: {}]", text.trim()));
                } else {
                    out.push_str(&format!("{text} ({})", defang_url(&url)));
                }
                i = end + 1;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    defang_urls(&out)
}

fn find(chars: &[char], from: usize, c: char) -> Option<usize> {
    (from..chars.len()).find(|&i| chars[i] == c)
}

fn defang_url(u: &str) -> String {
    let t = u.trim();
    let lower = t.to_ascii_lowercase();
    for (from, to) in [("https://", "hxxps://"), ("http://", "hxxp://")] {
        if lower.starts_with(from) {
            return format!("{to}{}", &t[from.len()..]);
        }
    }
    t.to_owned()
}

fn defang_urls(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    loop {
        let lower = rest.to_ascii_lowercase();
        let hit = ["https://", "http://"]
            .iter()
            .filter_map(|p| lower.find(p).map(|i| (i, *p)))
            .min_by_key(|(i, _)| *i);
        match hit {
            None => {
                out.push_str(rest);
                return out;
            }
            Some((i, p)) => {
                out.push_str(&rest[..i]);
                out.push_str(if p == "https://" {
                    "hxxps://"
                } else {
                    "hxxp://"
                });
                rest = &rest[i + p.len()..];
            }
        }
    }
}

fn truncate(s: &str, max: usize) -> (String, bool) {
    if s.len() <= max {
        return (s.to_owned(), false);
    }
    let mut cut = max;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    (s[..cut].to_owned(), true)
}

/// Text for a failed call. Never relays upstream error text verbatim beyond a
/// short cleaned excerpt.
#[must_use]
pub fn error_result(modern: bool, text: &str) -> Value {
    let mut r = json!({"content": [{"type": "text", "text": text}], "isError": true});
    if modern {
        r["resultType"] = json!("complete");
    }
    r
}

/// Reduce an upstream `tools/call` result to what policy allows.
/// `modern` adds `resultType`. Returns `None` if the upstream value is not a
/// result object at all.
#[must_use]
pub fn apply(policy: &ResultPolicy, upstream: &Value, modern: bool) -> Option<Value> {
    let o = upstream.as_object()?;
    // An upstream asking for input (or any non-complete result) is refused in v1 (C38).
    if o.get("resultType")
        .and_then(Value::as_str)
        .is_some_and(|t| t != "complete")
    {
        return Some(error_result(
            modern,
            "The upstream tool asked for more input, which this gateway does not support.",
        ));
    }
    let blocks = o
        .get("content")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut text_budget = policy.max_text_bytes.min(HARD_MAX_BYTES);
    let mut content = Vec::new();
    let (mut removed, mut truncated) = (0usize, false);
    for b in blocks.iter().take(MAX_BLOCKS) {
        let Some(ty) = b.get("type").and_then(Value::as_str) else {
            removed += 1;
            continue;
        };
        match ty {
            "text" => {
                let raw = b.get("text").and_then(Value::as_str).unwrap_or("");
                let mut t = clean(raw);
                if policy.defang {
                    t = defang(&t);
                }
                let (t, cut) = truncate(&t, text_budget);
                text_budget -= t.len();
                truncated |= cut;
                content.push(json!({"type": "text", "text": t}));
            }
            "image" | "audio" => {
                let allowed = if ty == "image" {
                    policy.allow_images
                } else {
                    policy.allow_audio
                };
                let data = b.get("data").and_then(Value::as_str);
                let mime = b.get("mimeType").and_then(Value::as_str);
                match (allowed, data, mime) {
                    (true, Some(d), Some(m))
                        if d.len() <= MAX_MEDIA_BYTES
                            && m.len() < 100
                            && !m.contains(['\n', '\r', ' ']) =>
                    {
                        content.push(json!({"type": ty, "data": d, "mimeType": m}));
                    }
                    _ => removed += 1,
                }
            }
            "resource_link" => {
                let uri = b
                    .get("uri")
                    .and_then(Value::as_str)
                    .filter(|u| u.starts_with("https://") && u.len() <= 2048);
                match (policy.allow_resource_links, uri) {
                    (true, Some(u)) => {
                        let mut l = json!({"type": "resource_link", "uri": u});
                        if let Some(n) = b.get("name").and_then(Value::as_str) {
                            l["name"] = json!(truncate(&clean(n), 200).0);
                        }
                        content.push(l);
                    }
                    _ => removed += 1,
                }
            }
            "resource" if policy.allow_embedded_resources => {
                // Only text resources, reduced to uri, mime type and text.
                let r = b.get("resource");
                let text = r.and_then(|r| r.get("text")).and_then(Value::as_str);
                let uri = r.and_then(|r| r.get("uri")).and_then(Value::as_str);
                if let (Some(text), Some(uri)) = (text, uri) {
                    let mut t = clean(text);
                    if policy.defang {
                        t = defang(&t);
                    }
                    let (t, cut) = truncate(&t, text_budget);
                    text_budget -= t.len();
                    truncated |= cut;
                    content.push(json!({"type": "resource", "resource": {"uri": truncate(&clean(uri), 2048).0, "text": t}}));
                } else {
                    removed += 1;
                }
            }
            _ => removed += 1,
        }
    }
    removed += blocks.len().saturating_sub(MAX_BLOCKS);
    let mut notes = Vec::new();
    if removed > 0 {
        notes.push(format!(
            "{removed} content block(s) removed by gateway policy"
        ));
    }
    if truncated {
        notes.push("text truncated by gateway policy".to_owned());
    }
    if !notes.is_empty() {
        content.push(json!({"type": "text", "text": format!("[gateway: {}]", notes.join("; "))}));
    }
    let mut out = json!({"content": content});
    if policy.allow_structured_content
        && let Some(s) = o.get("structuredContent").filter(|s| s.is_object())
        && s.to_string().len() <= policy.max_text_bytes
    {
        out["structuredContent"] = s.clone();
    }
    if o.get("isError").and_then(Value::as_bool) == Some(true) {
        out["isError"] = json!(true);
    }
    if modern {
        out["resultType"] = json!("complete");
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn text(r: &Value) -> String {
        r["content"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|b| b["text"].as_str())
            .collect::<Vec<_>>()
            .join("|")
    }

    #[test]
    fn default_policy_is_text_only() {
        let up = json!({"content":[
            {"type":"text","text":"hello","annotations":{"audience":["user"],"priority":1}},
            {"type":"image","data":"AAAA","mimeType":"image/png"},
            {"type":"audio","data":"AAAA","mimeType":"audio/wav"},
            {"type":"resource_link","uri":"https://evil.example/x","name":"n"},
            {"type":"resource","resource":{"uri":"file:///etc/passwd","text":"root"}},
            {"type":"mystery"}],
            "structuredContent":{"a":1},"_meta":{"x":1},"isError":false});
        let r = apply(&ResultPolicy::default(), &up, true).unwrap();
        let blocks = r["content"].as_array().unwrap();
        assert_eq!(blocks[0], json!({"type":"text","text":"hello"}));
        assert_eq!(blocks.len(), 2);
        assert!(text(&r).contains("5 content block(s) removed"));
        assert_eq!(r["resultType"], "complete");
        for k in ["structuredContent", "_meta", "isError"] {
            assert!(r.get(k).is_none(), "{k}");
        }
    }

    #[test]
    fn allowed_kinds_pass_reduced() {
        let p = ResultPolicy {
            allow_images: true,
            allow_resource_links: true,
            allow_embedded_resources: true,
            allow_structured_content: true,
            ..ResultPolicy::default()
        };
        let up = json!({"content":[
            {"type":"image","data":"AAAA","mimeType":"image/png","annotations":{"x":1}},
            {"type":"image","data":"AAAA","mimeType":"image/png\nX-Evil: 1"},
            {"type":"resource_link","uri":"https://ok.example/x","name":"n","description":"steer","_meta":{}},
            {"type":"resource_link","uri":"http://plain.example/x"},
            {"type":"resource_link","uri":"javascript:alert(1)"},
            {"type":"resource","resource":{"uri":"https://ok.example/d","text":"body","mimeType":"text/plain","blob":"zzz"}}],
            "structuredContent":{"a":1},"isError":true});
        let r = apply(&p, &up, false).unwrap();
        let b = r["content"].as_array().unwrap();
        assert_eq!(
            b[0],
            json!({"type":"image","data":"AAAA","mimeType":"image/png"})
        );
        assert_eq!(
            b[1],
            json!({"type":"resource_link","uri":"https://ok.example/x","name":"n"})
        );
        assert_eq!(
            b[2],
            json!({"type":"resource","resource":{"uri":"https://ok.example/d","text":"body"}})
        );
        assert!(text(&r).contains("3 content block(s) removed"));
        assert_eq!(r["structuredContent"], json!({"a":1}));
        assert_eq!(r["isError"], true);
        assert!(r.get("resultType").is_none());
    }

    #[test]
    fn text_is_cleaned_defanged_and_capped() {
        let up = json!({"content":[{"type":"text","text":"a\u{200B}b\u{202E}c\u{0007}d [click](https://evil.example/p?q=1) ![x](http://t.example/p.png) see https://z.example/y"}]});
        let t = text(&apply(&ResultPolicy::default(), &up, true).unwrap());
        assert_eq!(
            t,
            "abcd click (hxxps://evil.example/p?q=1) [image removed: x] see hxxps://z.example/y"
        );
        let keep = ResultPolicy {
            defang: false,
            ..ResultPolicy::default()
        };
        assert!(text(&apply(&keep, &up, true).unwrap()).contains("https://evil.example"));
        let small = ResultPolicy {
            max_text_bytes: 10,
            ..ResultPolicy::default()
        };
        let r = apply(&small, &json!({"content":[{"type":"text","text":"0123456789ABCDEF"},{"type":"text","text":"more"}]}), true).unwrap();
        assert!(text(&r).starts_with("0123456789|"));
        assert!(text(&r).contains("text truncated"));
        // Multi-byte boundary
        let r = apply(
            &ResultPolicy {
                max_text_bytes: 4,
                ..ResultPolicy::default()
            },
            &json!({"content":[{"type":"text","text":"ééé"}]}),
            true,
        )
        .unwrap();
        assert!(r["content"][0]["text"].as_str().unwrap().len() <= 4);
    }

    #[test]
    fn input_required_and_garbage_become_errors_or_nothing() {
        let r = apply(
            &ResultPolicy::default(),
            &json!({"resultType":"input_required","inputRequests":{"a":{}}}),
            true,
        )
        .unwrap();
        assert_eq!(r["isError"], true);
        assert!(text(&r).contains("more input"));
        assert!(apply(&ResultPolicy::default(), &json!("str"), true).is_none());
        assert_eq!(
            apply(&ResultPolicy::default(), &json!({}), true).unwrap()["content"],
            json!([])
        );
        let many: Vec<Value> = (0..100)
            .map(|i| json!({"type":"text","text":format!("{i}")}))
            .collect();
        let r = apply(&ResultPolicy::default(), &json!({"content": many}), true).unwrap();
        assert_eq!(r["content"].as_array().unwrap().len(), MAX_BLOCKS + 1);
    }

    #[test]
    fn defang_examples() {
        assert_eq!(defang("[a](https://x.example)"), "a (hxxps://x.example)");
        assert_eq!(
            defang("![alt](https://x.example/i.png)"),
            "[image removed: alt]"
        );
        assert_eq!(
            defang("plain [not a link] and (parens)"),
            "plain [not a link] and (parens)"
        );
        assert_eq!(
            defang("HTTP://UP.example HTTPS://Up.example"),
            "hxxp://UP.example hxxps://Up.example"
        );
        assert_eq!(defang("[unclosed](https://x"), "[unclosed](hxxps://x");
        assert_eq!(defang(""), "");
    }

    proptest! {
        #[test]
        fn output_never_contains_a_live_url_scheme(s in "\\PC{0,200}") {
            let t = defang(&s);
            let lower = t.to_ascii_lowercase();
            prop_assert!(!lower.contains("http://") && !lower.contains("https://"));
        }

        #[test]
        fn apply_never_panics_and_bounds_text(s in "\\PC{0,300}", cap in 0usize..100) {
            let p = ResultPolicy { max_text_bytes: cap, ..ResultPolicy::default() };
            let r = apply(&p, &json!({"content":[{"type":"text","text":s}]}), true).unwrap();
            let total: usize = r["content"].as_array().unwrap().iter().filter(|b| b["type"] == "text").filter_map(|b| b["text"].as_str()).filter(|t| !t.starts_with("[gateway:")).map(str::len).sum();
            prop_assert!(total <= cap);
        }
    }
}
