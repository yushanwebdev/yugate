use yugate_core::token::{DownstreamToken, UpstreamToken};

fn issue(_t: DownstreamToken) {}

fn main() {
    let u = UpstreamToken::from_connection_store("x".into());
    issue(u);
}
