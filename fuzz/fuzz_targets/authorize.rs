#![no_main]
use libfuzzer_sys::fuzz_target;
use yugate_core::authorize::{self, Gateway, RawAuthorize};

fuzz_target!(|data: (&str, &str, &str, &str, &str)| {
    let (client, redirect, state, challenge, resource) = data;
    let raw = RawAuthorize {
        response_type: Some("code"),
        client_id: Some(client),
        redirect_uri: Some(redirect),
        state: Some(state),
        code_challenge: Some(challenge),
        code_challenge_method: Some("S256"),
        scope: None,
        resource: vec![resource],
    };
    let registered = vec!["https://claude.ai/api/mcp/auth_callback".to_owned()];
    if let Ok(ok) = authorize::validate(&raw, &registered, &Gateway { mcp_url: "https://gw.example.org/mcp" }) {
        assert_eq!(ok.redirect_uri, registered[0]);
        let _ = authorize::response_url(&ok.redirect_uri, &[("code", "x")], ok.state.as_deref(), "https://gw.example.org");
    }
});
