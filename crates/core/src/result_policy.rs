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

/// How far a link's text or destination may extend. Bounds the work per `[`.
const LINK_WINDOW: usize = 1024;

/// Make links inert, in one pass over the text:
/// - `[t](u)` becomes `t (u')` and `![a](u)` becomes `[image removed: a]`;
/// - any `](` or `]:` that is left (nested, reference-style or unparseable
///   links) is split so no markdown link or definition can form;
/// - `http(s)://` becomes `hxxp(s)://`, any other `://` is bracketed, `www.`
///   is broken so bare hosts do not auto-link;
/// - `<` that opens a tag, comment or autolink is escaped.
#[must_use]
pub fn defang(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len() + 16);
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        match c {
            '!' if next == Some('[') => {
                if let Some((text, _, end)) = inline_link(&chars, i + 1) {
                    out.push_str(&format!("[image removed: {}]", text.trim()));
                    i = end;
                } else {
                    out.push_str("image: ");
                    i += 1;
                }
                continue;
            }
            '[' => {
                if let Some((text, url, end)) = inline_link(&chars, i) {
                    out.push_str(&format!("{text} ({})", url.trim()));
                    i = end;
                    continue;
                }
                out.push('[');
            }
            ']' if matches!(next, Some('(' | ':')) => out.push_str("] "),
            '<' if next.is_some_and(|n| n.is_ascii_alphabetic() || n == '/' || n == '!') => {
                out.push_str("&lt;");
            }
            c => out.push(c),
        }
        i += 1;
    }
    defang_urls(&out)
}

/// `[text](url)` starting at `open`. The text has no `[`; the destination has
/// no `(`, `[` or newline. Returns the text, the destination and the index after `)`.
fn inline_link(chars: &[char], open: usize) -> Option<(String, String, usize)> {
    let mut close = None;
    for (n, &c) in chars.iter().enumerate().skip(open + 1).take(LINK_WINDOW) {
        match c {
            '[' => return None,
            ']' => {
                close = Some(n);
                break;
            }
            _ => {}
        }
    }
    let close = close?;
    if chars.get(close + 1) != Some(&'(') {
        return None;
    }
    let mut end = None;
    for (n, &c) in chars.iter().enumerate().skip(close + 2).take(LINK_WINDOW) {
        match c {
            ')' => {
                end = Some(n);
                break;
            }
            '(' | '[' | '\n' => return None,
            _ => {}
        }
    }
    let end = end?;
    Some((
        chars[open + 1..close].iter().collect(),
        chars[close + 2..end].iter().collect(),
        end + 1,
    ))
}

/// Break URL schemes and bare `www.` hosts. One pass; ASCII lowercasing keeps byte offsets.
fn defang_urls(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    let mut out = String::with_capacity(s.len() + 8);
    let mut i = 0;
    while i < s.len() {
        let rest = &lower[i..];
        let (skip, repl) = if rest.starts_with("https://") {
            (8, "hxxps://")
        } else if rest.starts_with("http://") {
            (7, "hxxp://")
        } else if rest.starts_with("://") {
            (3, "[://]")
        } else if rest.starts_with("www.") {
            (4, "www[.]")
        } else {
            let ch = s[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        };
        out.push_str(repl);
        i += skip;
    }
    out
}

/// Clean, then cut to the budget, then defang, then cut again (defanging can grow text).
fn text_block(raw: &str, policy: &ResultPolicy, budget: usize) -> (String, bool) {
    let (t, cut1) = truncate(&clean(raw), budget);
    let t = if policy.defang { defang(&t) } else { t };
    let (t, cut2) = truncate(&t, budget);
    (t, cut1 || cut2)
}

/// Clean every string in a JSON value (and defang it when the policy says so).
/// `None` when the value is nested too deep or has too many nodes.
fn scrub(v: &Value, policy: &ResultPolicy, depth: usize, nodes: &mut usize) -> Option<Value> {
    *nodes += 1;
    if depth > 16 || *nodes > 4096 {
        return None;
    }
    Some(match v {
        Value::String(s) => {
            let t = clean(s);
            Value::String(if policy.defang { defang(&t) } else { t })
        }
        Value::Array(a) => Value::Array(
            a.iter()
                .map(|x| scrub(x, policy, depth + 1, nodes))
                .collect::<Option<_>>()?,
        ),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, x)| Some((clean(k), scrub(x, policy, depth + 1, nodes)?)))
                .collect::<Option<_>>()?,
        ),
        other => other.clone(),
    })
}

fn media_type_ok(ty: &str, m: &str) -> bool {
    m.len() < 100
        && m.strip_prefix(ty)
            .and_then(|r| r.strip_prefix('/'))
            .is_some_and(|sub| {
                !sub.is_empty()
                    && sub
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
            })
}

fn base64_ok(d: &str) -> bool {
    d.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
}

/// A URI the gateway will pass on: no control, invisible or whitespace characters.
fn uri_ok(u: &str) -> bool {
    u.len() <= 2048
        && !u
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_invisible(c))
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
                let (t, cut) = text_block(raw, policy, text_budget);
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
                        if d.len() <= MAX_MEDIA_BYTES && base64_ok(d) && media_type_ok(ty, m) =>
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
                    .filter(|u| u.starts_with("https://") && uri_ok(u));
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
                let uri = r
                    .and_then(|r| r.get("uri"))
                    .and_then(Value::as_str)
                    .filter(|u| uri_ok(u));
                if let (Some(text), Some(uri)) = (text, uri) {
                    let (t, cut) = text_block(text, policy, text_budget);
                    text_budget -= t.len();
                    truncated |= cut;
                    content.push(json!({"type": "resource", "resource": {"uri": uri, "text": t}}));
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
        && let Some(clean_value) = scrub(s, policy, 0, &mut 0)
    {
        out["structuredContent"] = clean_value;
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
        assert_eq!(defang("[unclosed](https://x"), "[unclosed] (hxxps://x");
        assert_eq!(defang(""), "");
    }

    #[test]
    fn defang_closes_the_known_bypasses() {
        for evil in [
            "[a [b](x)](//evil.example/p)",
            "![img][ref]\n\n[ref]: https://evil.example/i.png",
            "[a][r]\n[r]: //evil.example/x",
            "[a](ftp://evil.example/x)",
            "see www.evil.example/x now",
            "<img src=\"//evil.example/i.png\">",
            "<https://evil.example/x>",
            "[a](<//evil.example>)",
        ] {
            let t = defang(evil);
            assert!(!t.contains("]("), "{evil} -> {t}");
            assert!(!t.contains("]:"), "{evil} -> {t}");
            assert!(!t.to_lowercase().contains("http"), "{evil} -> {t}");
            assert!(!t.contains("ftp://"), "{evil} -> {t}");
            assert!(!t.contains("www."), "{evil} -> {t}");
            assert!(!t.contains("<img") && !t.contains("<h"), "{evil} -> {t}");
        }
    }

    #[test]
    fn defang_is_linear_on_hostile_input() {
        let start = std::time::Instant::now();
        for s in [
            "[".repeat(1_000_000),
            "http://".repeat(150_000),
            "[a](".repeat(250_000),
            "![".repeat(500_000),
            "[a]".repeat(300_000),
            "<a".repeat(500_000),
        ] {
            let _ = defang(&s);
        }
        let r = apply(
            &ResultPolicy {
                max_text_bytes: HARD_MAX_BYTES,
                ..ResultPolicy::default()
            },
            &json!({"content":[{"type":"text","text":"[".repeat(900_000)}]}),
            true,
        );
        assert!(r.is_some());
        // Debug builds are slow; the quadratic version took minutes even in release.
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
    }

    #[test]
    fn media_and_uris_are_validated_when_allowed() {
        let allow = ResultPolicy {
            allow_images: true,
            allow_resource_links: true,
            allow_embedded_resources: true,
            allow_structured_content: true,
            ..ResultPolicy::default()
        };
        let up = json!({"content":[
            {"type":"image","data":"AA AA","mimeType":"image/png"},
            {"type":"image","data":"AAAA","mimeType":"text/html"},
            {"type":"image","data":"AAAA","mimeType":"image/png\r\nX: y"},
            {"type":"image","data":"AAAA","mimeType":"image/png"},
            {"type":"resource_link","uri":"https://ok.example/a b","name":"n"},
            {"type":"resource_link","uri":"https://ok.example/a\u{200b}b","name":"n"},
            {"type":"resource","resource":{"uri":"https://ok.example/a\nb","text":"t"}},
            {"type":"resource","resource":{"uri":"https://ok.example/ok","text":"t"}}],
            "structuredContent":{"k":"see [x](https://evil.example/y) \u{200b}ok","n":[1,{"deep":"https://e.example"}]}});
        let r = apply(&allow, &up, true).unwrap();
        let kinds: Vec<_> = r["content"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| b["type"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, ["image", "resource", "text"], "{r}");
        let s = r["structuredContent"].to_string();
        assert!(!s.contains("https://") && !s.contains("]("), "{s}");
        assert!(!s.contains('\u{200b}'));
        // Too deep or too wide structured content is dropped rather than relayed raw.
        let mut deep = json!("x");
        for _ in 0..40 {
            deep = json!({"a": deep});
        }
        let r = apply(
            &allow,
            &json!({"content":[],"structuredContent":deep}),
            true,
        )
        .unwrap();
        assert!(r.get("structuredContent").is_none());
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
