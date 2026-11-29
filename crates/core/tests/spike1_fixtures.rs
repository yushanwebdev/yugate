//! Replays what claude.ai really sent (fixtures/spike1/claude-ai.jsonl)
//! through the core, so parsers are checked against real traffic, not our
//! assumptions. Compatibility itself is judged only by A1 (design, test plan).

use serde_json::Value;
use yugate_core::{
    authorize::{self, Gateway, RawAuthorize},
    b64, pkce,
};

fn rows() -> Vec<Value> {
    include_str!("../../../fixtures/spike1/claude-ai.jsonl")
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn notes(row: &Value) -> Value {
    serde_json::from_str(row["notes"].as_str().unwrap_or("{}")).unwrap()
}

#[test]
fn the_authorize_request_claude_sends_is_accepted() {
    let rows = rows();
    let row = rows
        .iter()
        .find(|r| r["path"] == "/authorize" && r["method"] == "GET")
        .expect("fixture has an /authorize request");
    let n = notes(row);
    // The CIMD document the recorder fetched, with its registered redirect URIs.
    let registered: Vec<String> = n["cimd"]["document"]["redirect_uris"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    let query = row["query"].as_str().unwrap();
    let pairs: Vec<(String, String)> =
        url::form_urlencoded::parse(query.trim_start_matches('?').as_bytes())
            .into_owned()
            .collect();
    let get = |k: &str| pairs.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    let resources: Vec<&str> = pairs
        .iter()
        .filter(|(k, _)| k == "resource")
        .map(|(_, v)| v.as_str())
        .collect();
    // The gateway URL comes from the Host header the request was sent to, not
    // from the request's own `resource`, so the resource check is not circular.
    let headers: Value = serde_json::from_str(row["req_headers"].as_str().unwrap()).unwrap();
    let host = headers["host"].as_str().expect("host header recorded");
    let mcp_url = format!("https://{host}/mcp");
    assert_eq!(
        resources,
        [mcp_url.as_str()],
        "claude.ai sent the gateway's /mcp URL as resource"
    );
    let mcp_url = mcp_url.as_str();

    let raw = RawAuthorize {
        response_type: get("response_type"),
        client_id: get("client_id"),
        redirect_uri: get("redirect_uri"),
        state: get("state"),
        code_challenge: get("code_challenge"),
        code_challenge_method: get("code_challenge_method"),
        scope: get("scope"),
        resource: resources.clone(),
    };
    let ok = authorize::validate(&raw, &registered, &Gateway { mcp_url })
        .expect("claude.ai's request validates");
    assert_eq!(
        ok.client_id,
        "https://claude.ai/oauth/mcp-oauth-client-metadata"
    );
    assert_eq!(ok.redirect_uri, "https://claude.ai/api/mcp/auth_callback");
    assert!(pkce::validate_challenge(&ok.code_challenge).is_ok());
    assert!(ok.state.is_some());
}

#[test]
fn every_scope_claude_sent_is_handled_without_error() {
    for row in rows()
        .iter()
        .filter(|r| r["path"] == "/authorize" && r["method"] == "GET")
    {
        let q = row["query"].as_str().unwrap();
        let scope = url::form_urlencoded::parse(q.trim_start_matches('?').as_bytes())
            .find(|(k, _)| k == "scope")
            .map(|(_, v)| v.into_owned());
        // `mcp` alone, or `mcp mcp:extra` after a step-up challenge: both yield the same effective scope.
        let eff = yugate_core::scope::effective(scope.as_deref());
        assert_eq!(eff.as_str(), "mcp");
    }
}

#[test]
fn claude_challenges_are_s256_digests() {
    for row in rows()
        .iter()
        .filter(|r| r["path"] == "/authorize" && r["method"] == "GET")
    {
        let q = row["query"].as_str().unwrap();
        let c = url::form_urlencoded::parse(q.trim_start_matches('?').as_bytes())
            .find(|(k, _)| k == "code_challenge")
            .map(|(_, v)| v.into_owned())
            .unwrap();
        assert_eq!(
            b64::decode(&c).unwrap().len(),
            32,
            "an S256 challenge is a 32-byte digest"
        );
    }
}

#[test]
fn mcp_requests_carry_agreeing_headers_and_meta() {
    let mut checked = 0;
    for row in rows()
        .iter()
        .filter(|r| r["path"] == "/mcp" && r["status"] == 200)
    {
        let h: Value = serde_json::from_str(row["req_headers"].as_str().unwrap()).unwrap();
        let body: Value = serde_json::from_str(row["req_body"].as_str().unwrap()).unwrap();
        let method = body["method"].as_str().unwrap();
        assert_eq!(
            h["mcp-method"], method,
            "Mcp-Method must equal the body method"
        );
        assert_eq!(h["mcp-protocol-version"], "2026-07-28");
        assert_eq!(
            body["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"], "2026-07-28",
            "version in _meta agrees with the header"
        );
        if method == "tools/call" {
            assert_eq!(
                h["mcp-name"], body["params"]["name"],
                "Mcp-Name must equal params.name"
            );
        }
        checked += 1;
    }
    assert!(
        checked >= 10,
        "fixture should hold real MCP requests, found {checked}"
    );
}
