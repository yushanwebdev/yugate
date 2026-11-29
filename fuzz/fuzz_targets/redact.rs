#![no_main]
use libfuzzer_sys::fuzz_target;
use yugate_core::redact;

// Oracle: a canary placed after a sensitive parameter never survives.
fuzz_target!(|data: &str| {
    let canary = "CANARYVALUE9f3a";
    if data.contains(canary) {
        return;
    }
    let input = format!("{}&refresh_token={canary}&x=1", data.replace(['&', '='], "_"));
    assert!(!redact::form_or_query(&input).contains(canary));
});
