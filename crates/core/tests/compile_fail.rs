//! C12: a downstream token can never become an upstream token, or the
//! reverse. These programs must fail to compile.

#[test]
fn token_types_do_not_convert() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/ui/*.rs");
}
