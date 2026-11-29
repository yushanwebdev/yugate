use yugate_core::token::UpstreamToken;

fn main() {
    let u = UpstreamToken::from_connection_store("x".into());
    // The raw value is private; only the fetch wrapper's header builder exists.
    let _raw: &String = &u.0;
}
