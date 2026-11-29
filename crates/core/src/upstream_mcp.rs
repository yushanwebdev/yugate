//! The gateway as an MCP client of an upstream server (endpoint E14).
//!
//! [`Client`] is generic over a [`Transport`] (one POST to the pinned
//! endpoint) and [`Credentials`] (the upstream bearer, from the connection's
//! Durable Object), so every path runs natively against scripted fakes. It
//! declares no elicitation, sampling or roots, and never forwards the
//! downstream token. `tools/call` is never retried after it may have been
//! delivered, except one retry after a 401 for tools the owner marked safe.
//!
//! Era handling: the era is detected with `server/discover` (modern,
//! 2026-07-28) and falls back to the legacy handshake (`initialize`, then the
//! session id if the server sets one). The adapter caches the era per
//! connection and passes it back as a hint.

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Map, Value, json};

use crate::{mcp::UpstreamError, tooldef};

pub const MODERN: &str = "2026-07-28";
pub const LEGACY: &str = "2025-11-25";
const CLIENT_NAME: &str = "yugate";
/// Pages drained from an upstream `tools/list`.
pub const MAX_PAGES: usize = 20;
const MAX_SSE_EVENTS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Era {
    Modern,
    Legacy,
}

#[derive(Debug, Clone)]
pub struct HttpResp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendError {
    Timeout,
    Unavailable,
    TooLarge,
}

/// One POST to the connection's pinned endpoint. The implementation owns the
/// URL, the deadline, the byte cap and the no-redirect rule.
#[allow(async_fn_in_trait)]
pub trait Transport {
    async fn post(&self, headers: &[(String, String)], body: &Value)
    -> Result<HttpResp, SendError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredError {
    /// The refresh token is dead or the owner never authorized: needs re-authorization.
    NeedsReauth,
    Unavailable,
}

#[allow(async_fn_in_trait)]
pub trait Credentials {
    /// The bearer to send, or `None` for a connection that needs none.
    /// `force_refresh` is set after a 401: refresh once, then return the new token.
    async fn bearer(&self, force_refresh: bool) -> Result<Option<String>, CredError>;
}

/// A tool's definition and the call's arguments, for `Mcp-Name` and `Mcp-Param-*`.
#[derive(Debug, Clone, Copy)]
pub struct ToolCall<'a> {
    pub name: &'a str,
    pub definition: &'a Value,
    pub arguments: &'a Value,
    /// The owner marked this tool safe to retry after a 401.
    pub retry_safe: bool,
}

pub struct Client<'a, T: Transport, C: Credentials> {
    pub transport: &'a T,
    pub creds: &'a C,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Listing {
    pub tools: Vec<Value>,
    pub ttl_ms: Option<u64>,
    pub era: Era,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Called {
    pub result: Value,
    pub era: Era,
}

fn header_value(v: &Value) -> Option<String> {
    let s = match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        _ => return None,
    };
    let plain = s.is_ascii() && !s.chars().any(|c| c.is_ascii_control()) && s.trim() == s;
    Some(if plain {
        s
    } else {
        format!("=?base64?{}?=", STANDARD.encode(s))
    })
}

fn base_headers(era: Era) -> Vec<(String, String)> {
    vec![
        ("Content-Type".into(), "application/json".into()),
        (
            "Accept".into(),
            "application/json, text/event-stream".into(),
        ),
        (
            "MCP-Protocol-Version".into(),
            if era == Era::Modern { MODERN } else { LEGACY }.into(),
        ),
    ]
}

fn modern_body(id: u64, method: &str, params: Value) -> Value {
    let mut p = match params {
        Value::Object(o) => o,
        _ => Map::new(),
    };
    p.insert(
        "_meta".into(),
        json!({
            "io.modelcontextprotocol/protocolVersion": MODERN,
            "io.modelcontextprotocol/clientInfo": {"name": CLIENT_NAME, "version": env!("CARGO_PKG_VERSION")},
            "io.modelcontextprotocol/clientCapabilities": {},
        }),
    );
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": p})
}

#[derive(Debug, PartialEq)]
enum Reply {
    Result(Value),
    /// A JSON-RPC error object: its code.
    Rpc(i64),
    /// Not a usable JSON-RPC answer.
    Garbage,
}

/// Incremental watcher for an event stream the server may leave open after
/// answering. Each byte is looked at a bounded number of times, so a hostile
/// stream of many tiny events costs linear work (not a re-parse per chunk).
#[derive(Debug, Default)]
pub struct SseWatch {
    pending: Vec<u8>,
    /// Where the boundary search resumes (a boundary can straddle two chunks).
    from: usize,
    events: usize,
}

impl SseWatch {
    /// Feed the next chunk. True once a complete event holds the response to request 1.
    pub fn push(&mut self, chunk: &[u8]) -> bool {
        self.pending.extend_from_slice(chunk);
        let mut start = 0;
        let mut hit = false;
        while let Some((end, skip)) = boundary(&self.pending, start.max(self.from)) {
            self.events += 1;
            if event_answers(&self.pending[start..end], 1) {
                hit = true;
                break;
            }
            start = end + skip;
            self.from = start;
            if self.events >= MAX_SSE_EVENTS {
                break;
            }
        }
        self.pending.drain(..start);
        self.from = self.pending.len().saturating_sub(3);
        hit
    }
}

/// The first blank line at or after `from`: `(end of event, bytes to skip)`.
fn boundary(buf: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut i = from;
    while i < buf.len() {
        if buf[i] == b'\n' {
            if buf.get(i + 1) == Some(&b'\n') {
                return Some((i, 2));
            }
            if buf.get(i + 1) == Some(&b'\r') && buf.get(i + 2) == Some(&b'\n') {
                return Some((i, 3));
            }
        }
        i += 1;
    }
    None
}

/// Whether one event (without its trailing blank line) is the JSON-RPC answer to `id`.
fn event_answers(event: &[u8], id: u64) -> bool {
    let Ok(text) = std::str::from_utf8(event) else {
        return false;
    };
    let mut data = String::new();
    for line in text.lines() {
        if let Some(d) = line.strip_prefix("data:") {
            data.push_str(d.strip_prefix(' ').unwrap_or(d));
            data.push('\n');
        }
    }
    serde_json::from_str::<Value>(data.trim_end()).is_ok_and(|d| {
        d.get("id") == Some(&json!(id))
            && (d.get("error").is_some() || matches!(d.get("result"), Some(Value::Object(_))))
    })
}

fn parse_reply(resp: &HttpResp, id: u64) -> Reply {
    let sse = resp
        .header("content-type")
        .is_some_and(|c| c.starts_with("text/event-stream"));
    let docs: Vec<Value> = if sse {
        let Ok(text) = std::str::from_utf8(&resp.body) else {
            return Reply::Garbage;
        };
        let mut out = Vec::new();
        let mut data = String::new();
        for line in text.lines().chain(std::iter::once("")) {
            if let Some(d) = line.strip_prefix("data:") {
                data.push_str(d.strip_prefix(' ').unwrap_or(d));
                data.push('\n');
            } else if line.is_empty() && !data.is_empty() {
                if let Ok(v) = serde_json::from_str::<Value>(data.trim_end()) {
                    out.push(v);
                }
                data.clear();
                if out.len() >= MAX_SSE_EVENTS {
                    break;
                }
            }
        }
        out
    } else {
        serde_json::from_slice(&resp.body).into_iter().collect()
    };
    for d in docs {
        if d.get("id") != Some(&json!(id)) {
            continue;
        }
        if let Some(e) = d.get("error") {
            return Reply::Rpc(e.get("code").and_then(Value::as_i64).unwrap_or(-32603));
        }
        if let Some(r @ Value::Object(_)) = d.get("result") {
            return Reply::Result(r.clone());
        }
    }
    Reply::Garbage
}

fn send_err(e: SendError) -> UpstreamError {
    match e {
        SendError::Timeout => UpstreamError::Timeout,
        SendError::Unavailable => UpstreamError::Unavailable,
        SendError::TooLarge => UpstreamError::TooLarge,
    }
}

fn cred_err(e: CredError) -> UpstreamError {
    match e {
        CredError::NeedsReauth => UpstreamError::NeedsReauth,
        CredError::Unavailable => UpstreamError::Unavailable,
    }
}

/// Whether a modern attempt was cleanly refused as "I do not speak this", so
/// nothing ran and the legacy path may be tried.
fn not_modern(resp: &HttpResp, reply: &Reply) -> bool {
    match reply {
        Reply::Rpc(code) => matches!(*code, -32601 | -32022 | -32600 | -32602),
        // A 200 that is not JSON-RPC (a captive portal, a WAF page) is not "I do not
        // speak this"; neither is an HTML error page. Only a plain refusal counts.
        Reply::Garbage => {
            matches!(resp.status, 400 | 404 | 405 | 406 | 415)
                && !resp
                    .header("content-type")
                    .is_some_and(|c| c.to_ascii_lowercase().contains("html"))
        }
        Reply::Result(_) => false,
    }
}

impl<T: Transport, C: Credentials> Client<'_, T, C> {
    /// POST with the bearer; on 401 refresh once and, if `retry`, send again.
    async fn post(
        &self,
        headers: &[(String, String)],
        body: &Value,
        retry: bool,
    ) -> Result<HttpResp, UpstreamError> {
        let mut force = false;
        for _ in 0..2 {
            let mut h = headers.to_vec();
            if let Some(t) = self.creds.bearer(force).await.map_err(cred_err)? {
                h.push(("Authorization".into(), format!("Bearer {t}")));
            }
            let resp = self.transport.post(&h, body).await.map_err(send_err)?;
            match resp.status {
                401 if !force => {
                    // Refresh now so the next call works; resend only if that is safe.
                    force = true;
                    if !retry {
                        self.creds.bearer(true).await.map_err(cred_err)?;
                        return Err(UpstreamError::AuthExpired);
                    }
                }
                401 => return Err(UpstreamError::NeedsReauth),
                403 => return Err(UpstreamError::Forbidden),
                _ => return Ok(resp),
            }
        }
        Err(UpstreamError::NeedsReauth)
    }

    /// Run one request in `era`; returns the result object.
    async fn request(
        &self,
        era: Era,
        method: &str,
        params: Value,
        extra: &[(String, String)],
        session: Option<&str>,
        retry: bool,
    ) -> Result<(HttpResp, Reply), UpstreamError> {
        let mut headers = base_headers(era);
        headers.extend_from_slice(extra);
        if let Some(s) = session {
            headers.push(("Mcp-Session-Id".into(), s.to_owned()));
        }
        let body = match era {
            Era::Modern => {
                headers.push(("Mcp-Method".into(), method.to_owned()));
                modern_body(1, method, params)
            }
            Era::Legacy => json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}),
        };
        let resp = self.post(&headers, &body, retry).await?;
        if resp.status == 429 || resp.status >= 500 {
            return Err(UpstreamError::Unavailable);
        }
        let reply = parse_reply(&resp, 1);
        Ok((resp, reply))
    }

    /// Detect the era. `hint` is the cached era; `None` probes.
    pub async fn detect(&self, hint: Option<Era>) -> Result<Era, UpstreamError> {
        if let Some(e) = hint {
            return Ok(e);
        }
        let (resp, reply) = self
            .request(Era::Modern, "server/discover", json!({}), &[], None, true)
            .await?;
        match reply {
            Reply::Result(_) => Ok(Era::Modern),
            ref r if not_modern(&resp, r) => Ok(Era::Legacy),
            _ => Err(UpstreamError::Protocol),
        }
    }

    /// Legacy handshake: `initialize`, then `notifications/initialized`.
    async fn legacy_session(&self) -> Result<Option<String>, UpstreamError> {
        let params = json!({
            "protocolVersion": LEGACY,
            "capabilities": {},
            "clientInfo": {"name": CLIENT_NAME, "version": env!("CARGO_PKG_VERSION")},
        });
        let (resp, reply) = self
            .request(Era::Legacy, "initialize", params, &[], None, true)
            .await?;
        if !matches!(reply, Reply::Result(_)) {
            return Err(UpstreamError::Protocol);
        }
        let session = resp.header("mcp-session-id").map(str::to_owned);
        let mut headers = base_headers(Era::Legacy);
        if let Some(s) = &session {
            headers.push(("Mcp-Session-Id".into(), s.clone()));
        }
        let note = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        // The answer to a notification is ignored beyond transport and auth errors.
        self.post(&headers, &note, true).await?;
        Ok(session)
    }

    /// Run a method in the detected era, doing the legacy handshake first if needed.
    async fn run(
        &self,
        era: Era,
        method: &str,
        params: Value,
        extra: &[(String, String)],
        retry: bool,
    ) -> Result<Reply, UpstreamError> {
        match era {
            Era::Modern => Ok(self
                .request(era, method, params, extra, None, retry)
                .await?
                .1),
            Era::Legacy => {
                let session = self.legacy_session().await?;
                Ok(self
                    .request(era, method, params, extra, session.as_deref(), retry)
                    .await?
                    .1)
            }
        }
    }

    /// Drain every page of `tools/list`.
    pub async fn list_tools(&self, hint: Option<Era>) -> Result<Listing, UpstreamError> {
        let era = self.detect(hint).await?;
        let mut tools = Vec::new();
        let mut cursor: Option<String> = None;
        let mut ttl: Option<u64> = None;
        for _ in 0..MAX_PAGES {
            let params = cursor
                .as_ref()
                .map_or_else(|| json!({}), |c| json!({"cursor": c}));
            let Reply::Result(r) = self.run(era, "tools/list", params, &[], true).await? else {
                return Err(UpstreamError::Protocol);
            };
            tools.extend(
                r.get("tools")
                    .and_then(Value::as_array)
                    .cloned()
                    .ok_or(UpstreamError::Protocol)?,
            );
            if let Some(t) = r.get("ttlMs").and_then(Value::as_u64) {
                ttl = Some(ttl.map_or(t, |x| x.min(t)));
            }
            match r.get("nextCursor").and_then(Value::as_str) {
                Some(c) if !c.is_empty() => cursor = Some(c.to_owned()),
                _ => {
                    return Ok(Listing {
                        tools,
                        ttl_ms: ttl,
                        era,
                    });
                }
            }
        }
        // More pages than we are willing to read: refuse rather than serve a partial list.
        Err(UpstreamError::TooLarge)
    }

    /// Call a tool. Never retried once delivered, except after a 401 for a retry-safe tool.
    pub async fn call_tool(
        &self,
        hint: Option<Era>,
        call: ToolCall<'_>,
    ) -> Result<Called, UpstreamError> {
        let era = self.detect(hint).await?;
        let mut extra = Vec::new();
        if era == Era::Modern {
            extra.push(("Mcp-Name".to_owned(), call.name.to_owned()));
            for (hdr, path) in tooldef::header_params(call.definition) {
                let mut v = Some(call.arguments);
                for k in &path {
                    v = v.and_then(|x| x.get(k));
                }
                if let Some(val) = v.filter(|v| !v.is_null()).and_then(header_value) {
                    extra.push((format!("Mcp-Param-{hdr}"), val));
                }
            }
        }
        let params = json!({"name": call.name, "arguments": call.arguments});
        match self
            .run(era, "tools/call", params, &extra, call.retry_safe)
            .await?
        {
            Reply::Result(result) => Ok(Called { result, era }),
            _ => Err(UpstreamError::Protocol),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_stream_watcher_stops_at_the_answer_even_split_across_chunks() {
        let ev = b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"a\":1}}\n\n";
        for cut in 1..ev.len() {
            let mut w = SseWatch::default();
            let first = w.push(&ev[..cut]);
            let second = w.push(&ev[cut..]);
            assert!(first || second, "cut at {cut}");
        }
        let crlf = b"data: {\"id\":1,\"result\":{}}\r\n\r\n";
        assert!(SseWatch::default().push(crlf));
        // Not the answer: wrong id, no blank line yet, a result that is not an object.
        assert!(!SseWatch::default().push(b"data: {\"id\":2,\"result\":{}}\n\n"));
        assert!(!SseWatch::default().push(b"data: {\"id\":1,\"result\":{}}\n"));
        assert!(!SseWatch::default().push(b"data: {\"id\":1,\"result\":3}\n\n"));
    }

    #[test]
    fn the_stream_watcher_is_linear_on_hostile_streams() {
        let started = std::time::Instant::now();
        let mut w = SseWatch::default();
        for _ in 0..20_000 {
            assert!(!w.push(b"data: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n"));
        }
        let mut w = SseWatch::default();
        for _ in 0..20_000 {
            assert!(!w.push(b"data: {}\n\n"));
        }
        assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
    }

    use super::*;
    use crate::store::block_on_ready as run;
    use std::cell::{Cell, RefCell};

    type Handler = Box<dyn Fn(&[(String, String)], &Value) -> Result<HttpResp, SendError>>;
    type Logged = (Vec<(String, String)>, Value);

    struct Fake {
        handler: Handler,
        log: RefCell<Vec<Logged>>,
    }

    impl Transport for Fake {
        async fn post(
            &self,
            headers: &[(String, String)],
            body: &Value,
        ) -> Result<HttpResp, SendError> {
            self.log.borrow_mut().push((headers.to_vec(), body.clone()));
            (self.handler)(headers, body)
        }
    }

    fn fake(
        h: impl Fn(&[(String, String)], &Value) -> Result<HttpResp, SendError> + 'static,
    ) -> Fake {
        Fake {
            handler: Box::new(h),
            log: RefCell::default(),
        }
    }

    struct Creds {
        token: RefCell<Option<String>>,
        refreshed: Cell<u32>,
        fail: Cell<Option<CredError>>,
    }

    impl Creds {
        fn new(t: Option<&str>) -> Self {
            Self {
                token: RefCell::new(t.map(Into::into)),
                refreshed: Cell::new(0),
                fail: Cell::new(None),
            }
        }
    }

    impl Credentials for Creds {
        async fn bearer(&self, force: bool) -> Result<Option<String>, CredError> {
            if let Some(e) = self.fail.get() {
                return Err(e);
            }
            if force {
                self.refreshed.set(self.refreshed.get() + 1);
                *self.token.borrow_mut() = Some(format!("fresh{}", self.refreshed.get()));
            }
            Ok(self.token.borrow().clone())
        }
    }

    fn json_resp(status: u16, v: Value) -> Result<HttpResp, SendError> {
        Ok(HttpResp {
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: v.to_string().into_bytes(),
        })
    }

    fn ok(v: Value) -> Result<HttpResp, SendError> {
        json_resp(200, json!({"jsonrpc":"2.0","id":1,"result":v}))
    }

    fn rpc_err(status: u16, code: i64) -> Result<HttpResp, SendError> {
        json_resp(
            status,
            json!({"jsonrpc":"2.0","id":1,"error":{"code":code,"message":"x"}}),
        )
    }

    fn method(b: &Value) -> &str {
        b["method"].as_str().unwrap_or("")
    }

    fn h<'a>(hs: &'a [(String, String)], k: &str) -> Option<&'a str> {
        hs.iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(k))
            .map(|(_, v)| v.as_str())
    }

    fn modern_server() -> Fake {
        fake(|_, b| match method(b) {
            "server/discover" => ok(json!({"supportedVersions":[MODERN]})),
            "tools/list" => ok(json!({"tools":[{"name":"a"}],"ttlMs":5000})),
            "tools/call" => ok(json!({"content":[{"type":"text","text":"hi"}]})),
            _ => rpc_err(404, -32601),
        })
    }

    fn legacy_server() -> Fake {
        fake(|hs, b| match method(b) {
            "server/discover" => rpc_err(400, -32601),
            "initialize" => Ok(HttpResp {
                status: 200,
                headers: vec![
                    ("content-type".into(), "application/json".into()),
                    ("Mcp-Session-Id".into(), "sess-1".into()),
                ],
                body: json!({"jsonrpc":"2.0","id":1,"result":{"protocolVersion":LEGACY}})
                    .to_string()
                    .into_bytes(),
            }),
            "notifications/initialized" => Ok(HttpResp {
                status: 202,
                headers: vec![],
                body: vec![],
            }),
            "tools/list" if h(hs, "mcp-session-id") == Some("sess-1") => {
                ok(json!({"tools":[{"name":"old"}]}))
            }
            "tools/call" if h(hs, "mcp-session-id") == Some("sess-1") => ok(json!({"content":[]})),
            _ => rpc_err(400, -32600),
        })
    }

    fn tool<'a>(def: &'a Value, args: &'a Value, safe: bool) -> ToolCall<'a> {
        ToolCall {
            name: "search",
            definition: def,
            arguments: args,
            retry_safe: safe,
        }
    }

    #[test]
    fn modern_upstream_needs_discover_then_one_request_per_operation() {
        let t = modern_server();
        let c = Creds::new(Some("up-token"));
        let cl = Client {
            transport: &t,
            creds: &c,
        };
        let l = run(cl.list_tools(None)).unwrap();
        assert_eq!(
            (l.era, l.ttl_ms, l.tools.len()),
            (Era::Modern, Some(5000), 1)
        );
        let log = t.log.borrow();
        assert_eq!(log.len(), 2);
        let (hs, body) = &log[1];
        assert_eq!(h(hs, "authorization"), Some("Bearer up-token"));
        assert_eq!(
            (h(hs, "mcp-protocol-version"), h(hs, "mcp-method")),
            (Some(MODERN), Some("tools/list"))
        );
        let meta = &body["params"]["_meta"];
        assert_eq!(meta["io.modelcontextprotocol/protocolVersion"], MODERN);
        assert_eq!(
            meta["io.modelcontextprotocol/clientCapabilities"],
            json!({}),
            "no elicitation, sampling or roots"
        );
        assert_eq!(meta["io.modelcontextprotocol/clientInfo"]["name"], "yugate");
        drop(log);
        // A cached era skips the probe.
        t.log.borrow_mut().clear();
        run(cl.call_tool(Some(Era::Modern), tool(&json!({}), &json!({}), false))).unwrap();
        assert_eq!(t.log.borrow().len(), 1);
    }

    #[test]
    fn a_connection_without_credentials_sends_no_authorization() {
        let t = modern_server();
        let c = Creds::new(None);
        run(Client {
            transport: &t,
            creds: &c,
        }
        .list_tools(None))
        .unwrap();
        assert!(
            t.log
                .borrow()
                .iter()
                .all(|(hs, _)| h(hs, "authorization").is_none())
        );
    }

    #[test]
    fn a_legacy_upstream_is_detected_and_its_session_id_carried() {
        let t = legacy_server();
        let c = Creds::new(Some("tok"));
        let cl = Client {
            transport: &t,
            creds: &c,
        };
        let l = run(cl.list_tools(None)).unwrap();
        assert_eq!(
            (l.era, l.tools[0]["name"].as_str()),
            (Era::Legacy, Some("old"))
        );
        let methods: Vec<_> = t
            .log
            .borrow()
            .iter()
            .map(|(_, b)| method(b).to_owned())
            .collect();
        assert_eq!(
            methods,
            [
                "server/discover",
                "initialize",
                "notifications/initialized",
                "tools/list"
            ]
        );
        // Legacy requests carry the legacy version and no modern _meta or Mcp-Method.
        let log = t.log.borrow();
        let (hs, body) = &log[3];
        assert_eq!(h(hs, "mcp-protocol-version"), Some(LEGACY));
        assert!(h(hs, "mcp-method").is_none() && body["params"].get("_meta").is_none());
        assert_eq!(h(hs, "mcp-session-id"), Some("sess-1"));
        drop(log);
        // With the era cached, a call is initialize, initialized, call (three posts, no probe).
        t.log.borrow_mut().clear();
        run(cl.call_tool(Some(Era::Legacy), tool(&json!({}), &json!({"q":1}), false))).unwrap();
        assert_eq!(t.log.borrow().len(), 3);
    }

    #[test]
    fn an_upstream_that_fails_both_ways_is_a_protocol_error_and_5xx_is_unavailable() {
        let c = Creds::new(None);
        let broken = fake(|_, _| rpc_err(400, -32600));
        assert_eq!(
            run(Client {
                transport: &broken,
                creds: &c
            }
            .list_tools(None)),
            Err(UpstreamError::Protocol)
        );
        let down = fake(|_, _| json_resp(503, json!({})));
        assert_eq!(
            run(Client {
                transport: &down,
                creds: &c
            }
            .list_tools(None)),
            Err(UpstreamError::Unavailable)
        );
        let slow = fake(|_, _| Err(SendError::Timeout));
        assert_eq!(
            run(Client {
                transport: &slow,
                creds: &c
            }
            .list_tools(None)),
            Err(UpstreamError::Timeout)
        );
        let big = fake(|_, _| Err(SendError::TooLarge));
        assert_eq!(
            run(Client {
                transport: &big,
                creds: &c
            }
            .list_tools(Some(Era::Modern))),
            Err(UpstreamError::TooLarge)
        );
    }

    #[test]
    fn sse_replies_are_read_and_unrelated_events_ignored() {
        let body = format!(
            "event: message\ndata: {}\n\n: keep-alive\n\nevent: message\ndata: {}\n\n",
            json!({"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}),
            json!({"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"streamed"}]}})
        );
        let t = fake(move |_, _| {
            Ok(HttpResp {
                status: 200,
                headers: vec![("Content-Type".into(), "text/event-stream".into())],
                body: body.clone().into_bytes(),
            })
        });
        let c = Creds::new(None);
        let got = run(Client {
            transport: &t,
            creds: &c,
        }
        .call_tool(Some(Era::Modern), tool(&json!({}), &json!({}), false)))
        .unwrap();
        assert_eq!(got.result["content"][0]["text"], "streamed");
        // A stream with no answer for our id is a protocol error.
        let none = fake(|_, _| {
            Ok(HttpResp {
                status: 200,
                headers: vec![("content-type".into(), "text/event-stream".into())],
                body: b"data: {\"jsonrpc\":\"2.0\",\"id\":99,\"result\":{}}\n\n".to_vec(),
            })
        });
        assert_eq!(
            run(Client {
                transport: &none,
                creds: &c
            }
            .call_tool(Some(Era::Modern), tool(&json!({}), &json!({}), false))),
            Err(UpstreamError::Protocol)
        );
    }

    #[test]
    fn pages_are_drained_and_the_smallest_ttl_wins() {
        let t = fake(|_, b| match (method(b), b["params"]["cursor"].as_str()) {
            ("tools/list", None) => {
                ok(json!({"tools":[{"name":"a"}],"nextCursor":"p2","ttlMs":9000}))
            }
            ("tools/list", Some("p2")) => {
                ok(json!({"tools":[{"name":"b"}],"nextCursor":"p3","ttlMs":2000}))
            }
            ("tools/list", Some("p3")) => ok(json!({"tools":[{"name":"c"}]})),
            _ => rpc_err(404, -32601),
        });
        let c = Creds::new(None);
        let l = run(Client {
            transport: &t,
            creds: &c,
        }
        .list_tools(Some(Era::Modern)))
        .unwrap();
        assert_eq!((l.tools.len(), l.ttl_ms), (3, Some(2000)));
        let endless = fake(|_, _| ok(json!({"tools":[],"nextCursor":"again"})));
        assert_eq!(
            run(Client {
                transport: &endless,
                creds: &c
            }
            .list_tools(Some(Era::Modern))),
            Err(UpstreamError::TooLarge)
        );
    }

    #[test]
    fn modern_calls_carry_the_upstream_name_and_mirrored_parameters() {
        let t = modern_server();
        let c = Creds::new(None);
        let def = json!({"name":"search","inputSchema":{"type":"object","properties":{"region":{"type":"string","x-mcp-header":"Region"},"n":{"type":"integer","x-mcp-header":"Limit"},"skip":{"type":"string","x-mcp-header":"Skip"}}}});
        let args = json!({"region":"Zürich","n":5});
        run(Client {
            transport: &t,
            creds: &c,
        }
        .call_tool(Some(Era::Modern), tool(&def, &args, false)))
        .unwrap();
        let log = t.log.borrow();
        let hs = &log[0].0;
        assert_eq!(
            h(hs, "mcp-name"),
            Some("search"),
            "the upstream name, with no alias"
        );
        assert_eq!(
            h(hs, "mcp-param-region"),
            Some(format!("=?base64?{}?=", STANDARD.encode("Zürich")).as_str())
        );
        assert_eq!(h(hs, "mcp-param-limit"), Some("5"));
        assert!(
            h(hs, "mcp-param-skip").is_none(),
            "absent arguments send no header"
        );
        assert_eq!(log[0].1["params"]["name"], "search");
    }

    #[test]
    fn a_401_refreshes_once_and_only_safe_tools_are_resent() {
        let seen = std::rc::Rc::new(Cell::new(0u32));
        let s2 = seen.clone();
        let t = fake(move |hs, _| {
            s2.set(s2.get() + 1);
            if h(hs, "authorization") == Some("Bearer fresh1") {
                ok(json!({"content":[]}))
            } else {
                json_resp(401, json!({}))
            }
        });
        // Not safe: the token is refreshed but the call is not repeated.
        let c = Creds::new(Some("stale"));
        let r = run(Client {
            transport: &t,
            creds: &c,
        }
        .call_tool(Some(Era::Modern), tool(&json!({}), &json!({}), false)));
        assert_eq!(
            (r, seen.get(), c.refreshed.get()),
            (Err(UpstreamError::AuthExpired), 1, 1)
        );
        // Safe: resent once with the fresh token.
        seen.set(0);
        let c = Creds::new(Some("stale"));
        let r = run(Client {
            transport: &t,
            creds: &c,
        }
        .call_tool(Some(Era::Modern), tool(&json!({}), &json!({}), true)));
        assert!(r.is_ok());
        assert_eq!((seen.get(), c.refreshed.get()), (2, 1));
        // Still 401 after the refresh: the connection needs re-authorization. A 403 is a refusal, not a dead token.
        let always = fake(|_, _| json_resp(401, json!({})));
        let c = Creds::new(Some("x"));
        assert_eq!(
            run(Client {
                transport: &always,
                creds: &c
            }
            .call_tool(Some(Era::Modern), tool(&json!({}), &json!({}), true))),
            Err(UpstreamError::NeedsReauth)
        );
        assert_eq!(c.refreshed.get(), 1);
        let forbidden = fake(|_, _| json_resp(403, json!({})));
        assert_eq!(
            run(Client {
                transport: &forbidden,
                creds: &c
            }
            .call_tool(Some(Era::Modern), tool(&json!({}), &json!({}), false))),
            Err(UpstreamError::Forbidden)
        );
    }

    #[test]
    fn a_page_that_is_not_json_rpc_does_not_pin_the_era() {
        let portal = fake(|_, _| {
            Ok(HttpResp {
                status: 200,
                headers: vec![("content-type".into(), "text/html".into())],
                body: b"<html>sign in to the wifi</html>".to_vec(),
            })
        });
        let c = Creds::new(None);
        assert_eq!(
            run(Client {
                transport: &portal,
                creds: &c
            }
            .detect(None)),
            Err(UpstreamError::Protocol)
        );
        let waf = fake(|_, _| {
            Ok(HttpResp {
                status: 404,
                headers: vec![("content-type".into(), "text/html; charset=utf-8".into())],
                body: b"<html>not found</html>".to_vec(),
            })
        });
        assert_eq!(
            run(Client {
                transport: &waf,
                creds: &c
            }
            .detect(None)),
            Err(UpstreamError::Protocol)
        );
    }

    #[test]
    fn credential_failures_stop_the_request() {
        let t = modern_server();
        let c = Creds::new(Some("x"));
        c.fail.set(Some(CredError::NeedsReauth));
        assert_eq!(
            run(Client {
                transport: &t,
                creds: &c
            }
            .list_tools(None)),
            Err(UpstreamError::NeedsReauth)
        );
        c.fail.set(Some(CredError::Unavailable));
        assert_eq!(
            run(Client {
                transport: &t,
                creds: &c
            }
            .list_tools(None)),
            Err(UpstreamError::Unavailable)
        );
        assert!(
            t.log.borrow().is_empty(),
            "nothing is sent without a credential"
        );
    }

    #[test]
    fn rpc_errors_on_a_call_are_protocol_errors_and_never_retried() {
        let t = fake(|_, _| rpc_err(200, -32000));
        let c = Creds::new(None);
        assert_eq!(
            run(Client {
                transport: &t,
                creds: &c
            }
            .call_tool(Some(Era::Modern), tool(&json!({}), &json!({}), true))),
            Err(UpstreamError::Protocol)
        );
        assert_eq!(t.log.borrow().len(), 1);
    }
}
