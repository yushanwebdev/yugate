#![no_main]
use libfuzzer_sys::fuzz_target;
use yugate_core::pkce;

// Oracle: whatever `challenge_for` produces must verify, and verify never
// panics or accepts a different verifier.
fuzz_target!(|data: (&str, &str)| {
    let (verifier, other) = data;
    let _ = pkce::validate_challenge(other);
    if pkce::validate_verifier(verifier).is_ok() {
        let c = pkce::challenge_for(verifier);
        assert!(pkce::verify(verifier, &c));
        if other != verifier {
            assert!(!pkce::verify(other, &c));
        }
    } else {
        assert!(!pkce::verify(verifier, &pkce::challenge_for(verifier)));
    }
});
