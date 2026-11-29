use yugate_core::token::{DownstreamToken, UpstreamToken};

fn send_upstream(_t: &UpstreamToken) {}

fn main() {
    let d = DownstreamToken::from_presented("x".into());
    let u: UpstreamToken = d.into();
    send_upstream(&u);
}
