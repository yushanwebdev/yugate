#![no_main]
use libfuzzer_sys::fuzz_target;
use yugate_core::redirect;

// Oracle: an accepted match must agree with the WHATWG parser on scheme, host and path,
// and an accepted redirect URI is HTTPS or plain-HTTP loopback.
fuzz_target!(|data: (&str, &str)| {
    let (a, b) = data;
    let _ = redirect::canonicalize_resource(a);
    let _ = redirect::check_resource(&[a], "https://gw.example.org/mcp");
    if redirect::redirect_matches(a, b) {
        let (ua, ub) = (url::Url::parse(a).unwrap(), url::Url::parse(b).unwrap());
        assert_eq!(ua.scheme(), ub.scheme());
        assert_eq!(ua.host_str(), ub.host_str());
        assert_eq!(ua.path(), ub.path());
        assert!(redirect::validate_redirect_uri(b).is_ok());
    }
});
