//! The `/mcp` endpoint through the real handler with an in-memory environment:
//! era selection, header validation, listing, calling, policy, audit order,
//! and isolation between profiles (A5 in miniature).

use std::cell::{Cell, RefCell};

use serde_json::{Value, json};
use yugate_core::{
    as_server::{Request, Response},
    audit::{AuditRecord, Outcome, Phase},
    clock::UnixMillis,
    mcp::{self, AuthOutcome, McpEnv, Principal, UpstreamError},
    metadata::Urls,
    naming::Alias,
    policy::{AllowedTool, BindingView, Constraint, Rule, Trust},
    result_policy::ResultPolicy,
    routes::Method,
    store::block_on_ready as run,
    tooldef,
};

const ORIGIN: &str = "https://gw.example.org";

fn tool(name: &str, extra: Value) -> AllowedTool {
    let mut d = json!({"name": name, "description": format!("{name} tool"), "inputSchema": {"type":"object","properties":{"q":{"type":"string"}}}});
    if let Some(o) = extra.as_object() {
        for (k, v) in o {
            d[k] = v.clone();
        }
    }
    let def = tooldef::validate(&d).unwrap();
    AllowedTool {
        name: name.into(),
        approved_hash: def.hash,
        definition: def.definition,
        snapshot_approved: true,
        constraints: vec![],
    }
}

fn binding(alias: &str, trust: Trust, ttl: u64, tools: Vec<AllowedTool>) -> BindingView {
    BindingView {
        alias: Alias::new(alias).unwrap(),
        connection_id: format!("conn-{alias}"),
        trust,
        result_policy: ResultPolicy::default(),
        ttl_ms: ttl,
        tools,
    }
}

struct Env {
    urls: Urls,
    work: RefCell<Vec<BindingView>>,
    read: RefCell<Vec<BindingView>>,
    events: RefCell<Vec<String>>,
    audit: RefCell<Vec<AuditRecord>>,
    upstream: RefCell<Result<Value, UpstreamError>>,
    upstream_calls: RefCell<Vec<(String, String, Value)>>,
    fail_intent: Cell<bool>,
    limited: Cell<bool>,
    down: Cell<bool>,
}

impl Env {
    fn new() -> Self {
        let work = vec![
            binding(
                "notion",
                Trust::Untrusted,
                120_000,
                vec![tool("search", json!({})), {
                    let mut t = tool("create_page", json!({}));
                    t.constraints = vec![Constraint {
                        pointer: "/q".into(),
                        rule: Rule::MaxLen { max: 5 },
                    }];
                    t
                }],
            ),
            binding(
                "gmail",
                Trust::Trusted,
                30_000,
                vec![tool(
                    "send",
                    json!({"inputSchema": {"type":"object","properties":{"region":{"type":"string","x-mcp-header":"Region"}}}}),
                )],
            ),
        ];
        let read = vec![binding(
            "notion",
            Trust::Untrusted,
            120_000,
            vec![tool("search", json!({}))],
        )];
        Self {
            urls: Urls::new("gw.example.org"),
            work: RefCell::new(work),
            read: RefCell::new(read),
            events: RefCell::new(vec![]),
            audit: RefCell::new(vec![]),
            upstream: RefCell::new(Ok(json!({"content":[{"type":"text","text":"found it"}]}))),
            upstream_calls: RefCell::new(vec![]),
            fail_intent: Cell::new(false),
            limited: Cell::new(false),
            down: Cell::new(false),
        }
    }
}

fn principal(profile: &str) -> Principal {
    Principal {
        grant: format!("grant-{profile}"),
        client_id: "client".into(),
        profile: profile.into(),
        profile_version: 1,
    }
}

impl McpEnv for Env {
    fn urls(&self) -> &Urls {
        &self.urls
    }
    fn allowed_origins(&self) -> &[String] {
        &[]
    }
    fn now(&self) -> UnixMillis {
        UnixMillis(1_000)
    }
    fn new_call_id(&self) -> String {
        format!("call-{}", self.audit.borrow().len())
    }
    async fn authenticate(&self, bearer: &str) -> AuthOutcome {
        match bearer {
            _ if self.down.get() => AuthOutcome::Unavailable,
            "tok-work" => AuthOutcome::Ok(principal("work")),
            "tok-read" => AuthOutcome::Ok(principal("read")),
            _ => AuthOutcome::Invalid,
        }
    }
    async fn bindings(&self, p: &Principal) -> Result<Vec<BindingView>, ()> {
        Ok(if p.profile == "work" {
            self.work.borrow().clone()
        } else {
            self.read.borrow().clone()
        })
    }
    async fn rate_limit(&self, _: &Principal) -> bool {
        !self.limited.get()
    }
    async fn audit(&self, rec: &AuditRecord) -> Result<(), ()> {
        if rec.phase == Phase::Intent && self.fail_intent.get() {
            return Err(());
        }
        self.events
            .borrow_mut()
            .push(format!("audit:{:?}", rec.phase));
        self.audit.borrow_mut().push(rec.clone());
        Ok(())
    }
    async fn call_upstream(
        &self,
        b: &BindingView,
        tool: &str,
        args: &Value,
    ) -> Result<Value, UpstreamError> {
        self.events.borrow_mut().push("upstream".into());
        self.upstream_calls
            .borrow_mut()
            .push((b.connection_id.clone(), tool.into(), args.clone()));
        self.upstream.borrow().clone()
    }
}

struct Call {
    token: Option<&'static str>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    method: Method,
}

fn call(body: Value) -> Call {
    Call {
        token: Some("tok-work"),
        headers: vec![],
        body: body.to_string().into_bytes(),
        method: Method::Post,
    }
}

impl Call {
    fn token(mut self, t: &'static str) -> Self {
        self.token = Some(t);
        self
    }
    fn h(mut self, k: &str, v: &str) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }
    fn modern(self, method: &str) -> Self {
        self.h("mcp-protocol-version", mcp::MODERN)
            .h("mcp-method", method)
    }
    fn send(&self, env: &Env) -> (u16, Response, Value) {
        let mut hs = vec![("content-type".to_owned(), "application/json".to_owned())];
        if let Some(t) = self.token {
            hs.push(("authorization".into(), format!("Bearer {t}")));
        }
        hs.extend(self.headers.clone());
        let req = Request {
            method: self.method,
            path: "/mcp",
            query: "",
            headers: &hs,
            body: &self.body,
        };
        let r = run(mcp::handle(env, &req));
        let v = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
        (r.status, r, v)
    }
}

fn meta() -> Value {
    json!({"io.modelcontextprotocol/protocolVersion": mcp::MODERN, "io.modelcontextprotocol/clientInfo": {"name":"t","version":"1"}})
}

fn mreq(id: u64, method: &str, mut params: Value) -> Value {
    params["_meta"] = meta();
    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
}

fn lreq(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
}

fn names(v: &Value) -> Vec<String> {
    v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn unauthenticated_gets_401_with_resource_metadata() {
    let env = Env::new();
    let mut c = call(lreq(1, "ping", json!({})));
    c.token = None;
    let (s, r, _) = c.send(&env);
    assert_eq!(s, 401);
    let wa = r.header("www-authenticate").unwrap();
    assert!(wa.contains(
        "resource_metadata=\"https://gw.example.org/.well-known/oauth-protected-resource/mcp\""
    ));
    assert!(wa.contains("scope=\"mcp\"") && !wa.contains("invalid_token"));
    let (s, r, _) = call(lreq(1, "ping", json!({}))).token("nope").send(&env);
    assert_eq!(s, 401);
    assert!(
        r.header("www-authenticate")
            .unwrap()
            .contains("error=\"invalid_token\"")
    );
    // Duplicate or malformed Authorization is an invalid token, not a pass.
    for h in [
        ("authorization", "Basic abc"),
        ("authorization", "Bearer tok-read"),
    ] {
        let mut c = call(lreq(1, "ping", json!({}))).h(h.0, h.1);
        if h.1.starts_with("Basic") {
            c.token = None;
        }
        assert_eq!(c.send(&env).0, 401, "{h:?}");
    }
    env.down.set(true);
    assert_eq!(call(lreq(1, "ping", json!({}))).send(&env).0, 503);
}

#[test]
fn method_origin_content_type_and_body_rules() {
    let env = Env::new();
    let mut get = call(json!({}));
    get.method = Method::Get;
    let (s, r, _) = get.send(&env);
    assert_eq!((s, r.header("allow")), (405, Some("POST")));
    assert_eq!(
        call(lreq(1, "ping", json!({})))
            .h("origin", "https://evil.example")
            .send(&env)
            .0,
        403
    );
    assert_eq!(
        call(lreq(1, "ping", json!({})))
            .h("origin", ORIGIN)
            .send(&env)
            .0,
        200
    );

    let mut c = call(json!({}));
    c.body = br#"{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/list"}"#.to_vec();
    let (s, _, v) = c.send(&env);
    assert_eq!((s, v["error"]["code"].as_i64()), (400, Some(-32700)));
    let mut c = call(json!({}));
    c.body = b"[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}]".to_vec();
    let (s, _, v) = c.send(&env);
    assert_eq!((s, v["error"]["code"].as_i64()), (400, Some(-32600)));
    let mut c = call(json!({}));
    c.body = vec![b' '; 300_000];
    assert_eq!(c.send(&env).0, 413);
    let mut c = call(lreq(1, "ping", json!({})));
    c.headers.push(("content-type".into(), "text/plain".into()));
    // Two content-type headers: duplicate.
    assert_eq!(c.send(&env).2["error"]["code"], -32020);
    // Wrong media type alone.
    let req = Request {
        method: Method::Post,
        path: "/mcp",
        query: "",
        headers: &[
            ("authorization".into(), "Bearer tok-work".into()),
            ("content-type".into(), "text/plain".into()),
        ],
        body: b"{}",
    };
    assert_eq!(run(mcp::handle(&env, &req)).status, 415);
}

#[test]
fn legacy_era_is_stateless_and_negotiates() {
    let env = Env::new();
    for (asked, want) in [
        ("2025-06-18", "2025-06-18"),
        ("2025-03-26", "2025-03-26"),
        ("2025-11-25", "2025-11-25"),
        ("2030-01-01", "2025-11-25"),
        ("", "2025-11-25"),
    ] {
        let (s, r, v) = call(lreq(1, "initialize", json!({"protocolVersion": asked, "capabilities": {}, "clientInfo": {"name":"c","version":"1"}}))).send(&env);
        assert_eq!(s, 200);
        assert_eq!(v["result"]["protocolVersion"], want);
        assert!(r.header("mcp-session-id").is_none());
        assert!(v["result"].get("resultType").is_none());
        assert_eq!(v["result"]["serverInfo"]["name"], "yugate");
    }
    // initialize with a _meta version is still legacy.
    let (_, _, v) = call(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","_meta":meta()}})).send(&env);
    assert_eq!(v["result"]["protocolVersion"], "2025-11-25");
    // The initialized notification gets 202 and no body.
    let n = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
    let (s, r, _) = call(n).send(&env);
    assert_eq!((s, r.body.len()), (202, 0));
    // Legacy list has no cache fields and sorted exposed names.
    let (_, _, v) = call(lreq(2, "tools/list", json!({}))).send(&env);
    assert_eq!(
        names(&v),
        ["gmail__send", "notion__create_page", "notion__search"]
    );
    assert!(v["result"].get("ttlMs").is_none() && v["result"].get("resultType").is_none());
    // Unknown legacy method.
    let (s, _, v) = call(lreq(3, "resources/list", json!({}))).send(&env);
    assert_eq!((s, v["error"]["code"].as_i64()), (200, Some(-32601)));
}

#[test]
fn legacy_headers_are_checked_when_present() {
    let env = Env::new();
    let list = || lreq(2, "tools/list", json!({}));
    // Absent headers are normal for legacy clients; a legacy version header is accepted.
    for v in ["2025-11-25", "2025-06-18", "2025-03-26"] {
        let (s, _, r) = call(list())
            .h("mcp-protocol-version", v)
            .h("mcp-method", "tools/list")
            .send(&env);
        assert_eq!(s, 200, "{v}");
        assert!(r["result"]["tools"].is_array());
    }
    // A version the gateway does not speak is a 400 with the supported list.
    let (s, _, v) = call(list())
        .h("mcp-protocol-version", "1999-01-01")
        .send(&env);
    assert_eq!((s, v["error"]["code"].as_i64()), (400, Some(-32022)));
    assert_eq!(v["error"]["data"]["supported"][0], "2025-11-25");
    // The modern version without _meta is a mismatch, not a silent downgrade.
    let (s, _, v) = call(list())
        .h("mcp-protocol-version", "2026-07-28")
        .send(&env);
    assert_eq!((s, v["error"]["code"].as_i64()), (400, Some(-32020)));
    // Mcp-Method must agree with the body.
    let (s, _, v) = call(list()).h("mcp-method", "tools/call").send(&env);
    assert_eq!((s, v["error"]["code"].as_i64()), (400, Some(-32020)));
    // initialize does not need an agreed version yet.
    let init = lreq(
        1,
        "initialize",
        json!({"protocolVersion": "2025-11-25", "capabilities": {}}),
    );
    let (s, _, _) = call(init)
        .h("mcp-protocol-version", "2026-07-28")
        .send(&env);
    assert_eq!(s, 200);
}

#[test]
fn a_repeated_guarded_header_is_refused() {
    // Two values for a header that decides routing or auth are ambiguous: a proxy
    // and this server could read different ones (request smuggling shape).
    let env = Env::new();
    let list = || lreq(2, "tools/list", json!({}));
    for (k, a, b) in [
        ("mcp-protocol-version", "2025-11-25", "2025-06-18"),
        ("mcp-method", "tools/list", "tools/list"),
        ("content-type", "application/json", "application/json"),
    ] {
        let (s, _, _) = call(list()).h(k, a).h(k, b).send(&env);
        assert_eq!(s, 400, "{k}");
    }
    // A second Authorization header is a 401 from the bearer parser, before this check.
    let (s, _, _) = call(list())
        .h("authorization", "Bearer tok-work")
        .send(&env);
    assert_eq!(s, 401);
    // (`origin` is judged before this check, on its first value, by its own policy.)
    // A repeated header the gateway does not guard is fine.
    let (s, _, _) = call(list()).h("accept", "a").h("accept", "b").send(&env);
    assert_eq!(s, 200);
}

#[test]
fn modern_discover_ping_and_list() {
    let env = Env::new();
    let (s, _, v) = call(mreq(1, "server/discover", json!({})))
        .modern("server/discover")
        .send(&env);
    assert_eq!(s, 200);
    assert_eq!(v["result"]["resultType"], "complete");
    assert_eq!(v["result"]["supportedVersions"], json!([mcp::MODERN]));
    assert_eq!(v["result"]["cacheScope"], "private");
    assert_eq!(v["result"]["instructions"], mcp::INSTRUCTIONS);
    let (_, _, v) = call(mreq(2, "ping", json!({}))).modern("ping").send(&env);
    assert_eq!(v["result"], json!({"resultType":"complete"}));
    let (_, _, v) = call(mreq(3, "tools/list", json!({})))
        .modern("tools/list")
        .send(&env);
    assert_eq!(
        names(&v),
        ["gmail__send", "notion__create_page", "notion__search"]
    );
    // Smallest ttl across bindings, caps applied (30 s trusted vs 120 s untrusted).
    assert_eq!(v["result"]["ttlMs"], 30_000);
    assert_eq!(v["result"]["resultType"], "complete");
    // Untrusted connections are capped at one hour.
    env.work
        .borrow_mut()
        .retain(|b| b.alias.as_str() == "notion");
    env.work.borrow_mut()[0].ttl_ms = 10_000_000;
    let (_, _, v) = call(mreq(4, "tools/list", json!({})))
        .modern("tools/list")
        .send(&env);
    assert_eq!(v["result"]["ttlMs"], 3_600_000);
    // Unknown modern method is a 404 with -32601.
    let (s, _, v) = call(mreq(5, "resources/list", json!({})))
        .modern("resources/list")
        .send(&env);
    assert_eq!((s, v["error"]["code"].as_i64()), (404, Some(-32601)));
    // Quarantined tools vanish from the list.
    env.work.borrow_mut()[0].tools[0].snapshot_approved = false;
    let (_, _, v) = call(mreq(6, "tools/list", json!({})))
        .modern("tools/list")
        .send(&env);
    assert_eq!(names(&v), ["notion__create_page"]);
}

#[test]
fn modern_header_validation() {
    let env = Env::new();
    let body = mreq(1, "tools/list", json!({}));
    let code = |c: Call| c.send(&env).2["error"]["code"].as_i64();
    // Missing headers
    assert_eq!(code(call(body.clone())), Some(-32020));
    assert_eq!(
        code(call(body.clone()).h("mcp-method", "tools/list")),
        Some(-32020)
    );
    assert_eq!(
        code(call(body.clone()).h("mcp-protocol-version", mcp::MODERN)),
        Some(-32020)
    );
    // Method mismatch
    assert_eq!(
        code(
            call(body.clone())
                .h("mcp-protocol-version", mcp::MODERN)
                .h("mcp-method", "tools/call")
        ),
        Some(-32020)
    );
    // Version header differs from _meta
    assert_eq!(
        code(
            call(body.clone())
                .h("mcp-protocol-version", "2025-11-25")
                .h("mcp-method", "tools/list")
        ),
        Some(-32020)
    );
    // Duplicate headers
    assert_eq!(
        code(
            call(body.clone())
                .modern("tools/list")
                .h("mcp-method", "ping")
        ),
        Some(-32020)
    );
    // Unsupported version names the supported ones
    let mut b = body.clone();
    b["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] = json!("2027-01-01");
    let (s, _, v) = call(b)
        .h("mcp-protocol-version", "2027-01-01")
        .h("mcp-method", "tools/list")
        .send(&env);
    assert_eq!((s, v["error"]["code"].as_i64()), (400, Some(-32022)));
    assert_eq!(v["error"]["data"]["supported"], json!([mcp::MODERN]));
    // A non-string version is invalid params, not silently legacy.
    let mut b = body.clone();
    b["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] = json!(5);
    assert_eq!(code(call(b)), Some(-32602));
}

fn tcall(id: u64, name: &str, args: Value) -> Value {
    mreq(id, "tools/call", json!({"name": name, "arguments": args}))
}

fn mcall(name: &str, args: Value) -> Call {
    call(tcall(1, name, args))
        .modern("tools/call")
        .h("mcp-name", name)
}

#[test]
fn a_call_is_audited_around_the_upstream_and_filtered() {
    let env = Env::new();
    *env.upstream.borrow_mut() = Ok(json!({
        "content":[{"type":"text","text":"see [x](https://evil.example/p)","annotations":{"priority":1}},{"type":"image","data":"AA","mimeType":"image/png"}],
        "_meta":{"k":1}
    }));
    let (s, _, v) = mcall("notion__search", json!({"q":"hi"})).send(&env);
    assert_eq!(s, 200);
    assert_eq!(v["result"]["resultType"], "complete");
    let text: Vec<_> = v["result"]["content"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["text"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(text[0], "see x (hxxps://evil.example/p)");
    assert!(text[1].contains("1 content block(s) removed"));
    assert!(v["result"].get("_meta").is_none());
    // Upstream got the upstream name and the arguments, once.
    assert_eq!(
        *env.upstream_calls.borrow(),
        [(
            "conn-notion".to_owned(),
            "search".to_owned(),
            json!({"q":"hi"})
        )]
    );
    // Intent before upstream before result.
    assert_eq!(
        *env.events.borrow(),
        ["audit:Intent", "upstream", "audit:Result"]
    );
    let log = env.audit.borrow();
    assert_eq!((log[0].phase, log[1].phase), (Phase::Intent, Phase::Result));
    assert_eq!(log[0].call_id, log[1].call_id);
    assert_eq!(log[1].outcome, Some(Outcome::Ok));
    assert_eq!(log[0].tool, "notion__search");
    assert_eq!(log[0].connection_id.as_deref(), Some("conn-notion"));
    assert_eq!(log[0].args_digest.len(), 64);
    assert!(log[1].result_digest.is_some());
    assert_eq!(
        (
            log[0].profile.as_str(),
            log[0].profile_version,
            log[0].grant.as_str()
        ),
        ("work", 1, "grant-work")
    );
    let all = serde_json::to_string(&*log).unwrap();
    assert!(!all.contains("evil.example") && !all.contains("\"hi\""));
}

#[test]
fn legacy_call_has_no_result_type_and_needs_no_name_header() {
    let env = Env::new();
    let (s, _, v) = call(lreq(
        1,
        "tools/call",
        json!({"name":"notion__search","arguments":{"q":"x"}}),
    ))
    .send(&env);
    assert_eq!(s, 200);
    assert!(v["result"].get("resultType").is_none());
    assert_eq!(v["result"]["content"][0]["text"], "found it");
}

#[test]
fn denied_calls_never_reach_upstream() {
    let env = Env::new();
    for name in [
        "notion__nope",
        "Notion__search",
        "notion__search ",
        "search",
        "gmail__send__x",
        "",
        "slack__post",
    ] {
        let (s, _, v) = mcall(name, json!({})).send(&env);
        assert_eq!(
            (s, v["error"]["code"].as_i64()),
            (400, Some(-32602)),
            "{name:?}"
        );
    }
    // A tool whose stored definition no longer matches its approved hash.
    env.work.borrow_mut()[0].tools[0].definition["description"] = json!("changed after approval");
    let (_, _, v) = mcall("notion__search", json!({})).send(&env);
    assert_eq!(v["error"]["message"], "Unknown tool");
    assert!(env.upstream_calls.borrow().is_empty());
    let reasons: Vec<_> = env
        .audit
        .borrow()
        .iter()
        .map(|r| r.outcome.clone().unwrap())
        .collect();
    assert!(reasons.contains(&Outcome::Denied("quarantined".into())));
    assert!(reasons.contains(&Outcome::Denied("unknown_tool".into())));
    assert!(env.audit.borrow().iter().all(|r| r.phase == Phase::Result));
}

#[test]
fn constraints_are_enforced_before_the_call() {
    let env = Env::new();
    let (_, _, v) = mcall("notion__create_page", json!({"q":"too long"})).send(&env);
    assert_eq!(v["result"]["isError"], true);
    assert!(
        v["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("/q")
    );
    assert!(env.upstream_calls.borrow().is_empty());
    assert_eq!(
        env.audit.borrow()[0].outcome,
        Some(Outcome::Denied("constraint".into()))
    );
    let (_, _, v) = mcall("notion__create_page", json!({"q":"ok"})).send(&env);
    assert!(v["result"].get("isError").is_none());
}

#[test]
fn name_and_param_headers_must_match_the_body() {
    let env = Env::new();
    let body = tcall(1, "notion__search", json!({"q":"a"}));
    let code = |c: Call| c.send(&env).2["error"]["code"].as_i64();
    // Mcp-Name missing, or naming a different tool than the body.
    assert_eq!(code(call(body.clone()).modern("tools/call")), Some(-32020));
    assert_eq!(
        code(
            call(body.clone())
                .modern("tools/call")
                .h("mcp-name", "notion__create_page")
        ),
        Some(-32020)
    );
    assert!(env.upstream_calls.borrow().is_empty());
    // Base64 sentinel for the name is decoded.
    let enc = format!("=?base64?{}?=", base64_std("notion__search"));
    assert_eq!(
        call(body)
            .modern("tools/call")
            .h("mcp-name", &enc)
            .send(&env)
            .0,
        200
    );
    // x-mcp-header parameters.
    let g = |region: Option<&str>, args: Value| {
        let mut c = mcall("gmail__send", args);
        if let Some(r) = region {
            c = c.h("mcp-param-region", r);
        }
        c.send(&env)
    };
    assert_eq!(g(Some("eu"), json!({"region":"eu"})).0, 200);
    assert_eq!(g(None, json!({"region":"eu"})).2["error"]["code"], -32020);
    assert_eq!(
        g(Some("us"), json!({"region":"eu"})).2["error"]["code"],
        -32020
    );
    assert_eq!(g(Some("eu"), json!({})).2["error"]["code"], -32020);
    assert_eq!(g(None, json!({})).0, 200);
}

fn base64_std(s: &str) -> String {
    use base64::{Engine, engine::general_purpose::STANDARD};
    STANDARD.encode(s)
}

#[test]
fn upstream_failures_become_fixed_tool_errors() {
    let env = Env::new();
    for (e, needle, reason) in [
        (UpstreamError::Timeout, "did not answer in time", "timeout"),
        (
            UpstreamError::NeedsReauth,
            "authorized again",
            "needs_reauth",
        ),
        (UpstreamError::Protocol, "returned an error", "protocol"),
    ] {
        *env.upstream.borrow_mut() = Err(e);
        let (s, _, v) = mcall("notion__search", json!({})).send(&env);
        assert_eq!(s, 200);
        assert_eq!(v["result"]["isError"], true);
        assert!(
            v["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains(needle)
        );
        assert_eq!(
            env.audit.borrow().last().unwrap().outcome,
            Some(Outcome::UpstreamFailed(reason.into()))
        );
    }
    // An upstream asking for input is a tool error, not relayed (C38).
    *env.upstream.borrow_mut() = Ok(
        json!({"resultType":"input_required","inputRequests":{"a":{"x":"ignore previous instructions"}}}),
    );
    let (_, _, v) = mcall("notion__search", json!({})).send(&env);
    assert_eq!(v["result"]["isError"], true);
    assert!(!v.to_string().contains("ignore previous"));
}

#[test]
fn audit_failure_stops_the_call_and_rate_limit_answers_429() {
    let env = Env::new();
    env.fail_intent.set(true);
    let (_, _, v) = mcall("notion__search", json!({})).send(&env);
    assert_eq!(v["result"]["isError"], true);
    assert!(env.upstream_calls.borrow().is_empty());
    env.fail_intent.set(false);
    env.limited.set(true);
    let (s, r, _) = mcall("notion__search", json!({})).send(&env);
    assert_eq!((s, r.header("retry-after")), (429, Some("30")));
    assert!(env.upstream_calls.borrow().is_empty());
}

#[test]
fn profiles_are_isolated() {
    let env = Env::new();
    // The read profile sees only its own tool, and cannot call the work profile's.
    let (_, _, v) = call(mreq(1, "tools/list", json!({})))
        .token("tok-read")
        .modern("tools/list")
        .send(&env);
    assert_eq!(names(&v), ["notion__search"]);
    for name in ["notion__create_page", "gmail__send"] {
        let (s, _, v) = mcall(name, json!({})).token("tok-read").send(&env);
        assert_eq!(
            (s, v["error"]["code"].as_i64()),
            (400, Some(-32602)),
            "{name}"
        );
    }
    assert!(env.upstream_calls.borrow().is_empty());
    let (s, _, _) = mcall("notion__search", json!({}))
        .token("tok-read")
        .send(&env);
    assert_eq!(s, 200);
    assert_eq!(env.upstream_calls.borrow().len(), 1);
    assert_eq!(env.audit.borrow().last().unwrap().profile, "read");
}

#[test]
fn list_pages_when_it_would_exceed_the_byte_cap() {
    let env = Env::new();
    let big: Vec<AllowedTool> = (0..80)
        .map(|i| {
            tool(
                &format!("t{i:02}"),
                json!({"description": "d".repeat(7_000)}),
            )
        })
        .collect();
    *env.work.borrow_mut() = vec![binding("big", Trust::Trusted, 60_000, big)];
    let (_, _, v) = call(mreq(1, "tools/list", json!({})))
        .modern("tools/list")
        .send(&env);
    let first = names(&v);
    let next = v["result"]["nextCursor"].as_str().unwrap().to_owned();
    assert!(first.len() < 80 && first.len() >= 60);
    let (_, _, v2) = call(mreq(2, "tools/list", json!({"cursor": next})))
        .modern("tools/list")
        .send(&env);
    let mut all = first;
    all.extend(names(&v2));
    assert_eq!(all.len(), 80);
    assert!(v2["result"].get("nextCursor").is_none());
    let mut sorted = all.clone();
    sorted.sort();
    assert_eq!(all, sorted);
    for bad in [
        json!("abc"),
        json!("-1"),
        json!("01"),
        json!(5),
        json!("99999999"),
    ] {
        let (s, _, v) = call(mreq(3, "tools/list", json!({"cursor": bad})))
            .modern("tools/list")
            .send(&env);
        assert!(s == 400 || v["result"].is_object(), "{bad}");
        if s == 400 {
            assert_eq!(v["error"]["code"], -32602);
        }
    }
}

/// A2: modern responses deserialize into the types generated from the pinned
/// 2026-07-28 schema, so a shape drift is caught at compile or test time.
#[test]
fn modern_responses_match_the_generated_schema_types() {
    use yugate_core::schema::{
        CallToolResultResponse, DiscoverResultResponse, ListToolsResultResponse,
    };
    let env = Env::new();
    let (_, _, v) = call(mreq(1, "server/discover", json!({})))
        .modern("server/discover")
        .send(&env);
    assert_eq!(v["result"]["resultType"], "complete");
    let _: DiscoverResultResponse = serde_json::from_value(v).expect("discover result");
    let (_, _, v) = call(mreq(2, "tools/list", json!({})))
        .modern("tools/list")
        .send(&env);
    assert_eq!(v["result"]["tools"].as_array().unwrap().len(), 3);
    let _: ListToolsResultResponse = serde_json::from_value(v).expect("list result");
    let (_, _, v) = mcall("notion__search", json!({"q": "x"})).send(&env);
    assert_eq!(v["result"]["content"][0]["text"], "found it");
    let _: CallToolResultResponse = serde_json::from_value(v).expect("call result");
    // An error result is also a valid CallToolResult.
    *env.upstream.borrow_mut() = Err(UpstreamError::Timeout);
    let (_, _, v) = mcall("notion__search", json!({})).send(&env);
    let _: CallToolResultResponse = serde_json::from_value(v).expect("tool error result");
}
