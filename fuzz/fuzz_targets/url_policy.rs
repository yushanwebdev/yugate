#![no_main]
use libfuzzer_sys::fuzz_target;
use yugate_core::url_policy;

// Oracle: an accepted URL is https, has a dotted domain name and no explicit port,
// and is not under the blocked zone.
fuzz_target!(|data: &str| {
    if let Ok(u) = url_policy::check_outbound(data, &["gw.example.org"]) {
        assert_eq!(u.scheme(), "https");
        assert!(matches!(u.host(), Some(url::Host::Domain(d)) if d.contains('.') && d != "gw.example.org" && !d.ends_with(".gw.example.org")));
        assert!(u.port().is_none());
    }
});
