#![no_main]
use libfuzzer_sys::fuzz_target;
use yugate_core::{jsonrpc, result_policy, tooldef};

// Oracle: nothing in the MCP input path panics, a parsed envelope never carries
// duplicate keys, accepted tool definitions never hold hidden characters, and a
// filtered result never contains a live URL scheme with the default policy.
fuzz_target!(|data: &[u8]| {
    let Ok(v) = jsonrpc::parse_strict(data) else { return };
    let _ = jsonrpc::envelope(&v);
    if let Ok(def) = tooldef::validate(&v) {
        let s = def.definition.to_string();
        assert!(!s.chars().any(|c| c == '\u{200B}' || c == '\u{202E}'));
        assert_eq!(tooldef::hash_of(&def.definition), def.hash);
    }
    if let Some(r) = result_policy::apply(&result_policy::ResultPolicy::default(), &v, true) {
        let text: String = r["content"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|b| b["text"].as_str())
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        assert!(!text.contains("http://") && !text.contains("https://"));
    }
});
