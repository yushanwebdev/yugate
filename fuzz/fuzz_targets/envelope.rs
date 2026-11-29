#![no_main]
use libfuzzer_sys::fuzz_target;
use yugate_core::envelope;

fuzz_target!(|data: &str| {
    let _ = envelope::key_id_of(data);
    let _ = envelope::needs_rotation(data, "v4");
});
