#![no_main]
use libfuzzer_sys::fuzz_target;
use yugate_core::{grant_token::TokenKeys, token::DownstreamToken};

// Oracle: random strings never verify as a token signed with a key the fuzzer does not know.
fuzz_target!(|data: &str| {
    let keys = TokenKeys::new("k1", vec![("k1".into(), vec![7; 32])]).unwrap();
    assert!(keys.verify(&DownstreamToken::from_presented(data.to_owned())).is_none());
});
