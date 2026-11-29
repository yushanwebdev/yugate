//! The outbound fetch wrapper for client metadata documents (C26): GET only,
//! redirects refused, a streamed byte cap and a deadline. The URL policy ran
//! before this is called.

use futures::{FutureExt, StreamExt, future::Either, pin_mut};
use worker::{Delay, Fetch, Headers, Method, Request, RequestInit, RequestRedirect, Url};

const DEADLINE_MS: u64 = 4_000;

pub async fn fetch_capped(url: &str, cap: usize) -> Result<Vec<u8>, ()> {
    let work = fetch_inner(url, cap).fuse();
    let timer = Delay::from(std::time::Duration::from_millis(DEADLINE_MS)).fuse();
    pin_mut!(work, timer);
    match futures::future::select(work, timer).await {
        Either::Left((r, _)) => r,
        Either::Right(_) => Err(()),
    }
}

async fn fetch_inner(url: &str, cap: usize) -> Result<Vec<u8>, ()> {
    Url::parse(url).map_err(|_| ())?;
    let headers = Headers::new();
    headers.set("Accept", "application/json").map_err(|_| ())?;
    let mut init = RequestInit::new();
    init.with_method(Method::Get)
        .with_redirect(RequestRedirect::Manual)
        .with_headers(headers);
    let req = Request::new_with_init(url, &init).map_err(|_| ())?;
    let mut resp = Fetch::Request(req).send().await.map_err(|_| ())?;
    if resp.status_code() != 200 {
        return Err(());
    }
    if resp
        .headers()
        .get("content-length")
        .ok()
        .flatten()
        .and_then(|v| v.parse::<usize>().ok())
        .is_some_and(|n| n > cap)
    {
        return Err(());
    }
    let mut stream = resp.stream().map_err(|_| ())?;
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| ())?;
        if out.len() + chunk.len() > cap {
            return Err(());
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}
