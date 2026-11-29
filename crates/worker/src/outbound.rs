//! The outbound fetch wrapper (C26): the URL policy runs first, then one
//! request with redirects refused, a streamed byte cap and a deadline. Used
//! for client metadata documents, upstream discovery, token and registration
//! endpoints, and upstream MCP calls.

use futures::{FutureExt, StreamExt, future::Either, pin_mut};
use serde_json::Value;
use worker::{Delay, Fetch, Headers, Method, Request, RequestInit, RequestRedirect, Url};
use yugate_core::{upstream_mcp::HttpResp, upstream_oauth::FormRequest, url_policy};

const DEADLINE_MS: u64 = 4_000;
/// Discovery, token and registration documents are small.
pub const DOC_MAX_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Policy,
    Timeout,
    TooLarge,
    Network,
}

pub struct Sent {
    pub resp: HttpResp,
}

/// Send one request. `deadline_ms` bounds the whole exchange including the body.
pub async fn send(
    method: Method,
    url: &str,
    headers: &[(String, String)],
    body: Option<String>,
    cap: usize,
    deadline_ms: u64,
) -> Result<Sent, Failure> {
    // On timeout the request is aborted, not just forgotten: dropping the future alone
    // would leave the connection (and an upstream still working) running.
    let controller = worker::AbortController::default();
    let signal = controller.signal();
    let work = send_inner(method, url, headers, body, cap, &signal).fuse();
    let timer = Delay::from(std::time::Duration::from_millis(deadline_ms)).fuse();
    pin_mut!(work, timer);
    match futures::future::select(work, timer).await {
        Either::Left((r, _)) => r,
        Either::Right(_) => {
            controller.abort();
            Err(Failure::Timeout)
        }
    }
}

async fn send_inner(
    method: Method,
    url: &str,
    headers: &[(String, String)],
    body: Option<String>,
    cap: usize,
    signal: &worker::AbortSignal,
) -> Result<Sent, Failure> {
    Url::parse(url).map_err(|_| Failure::Policy)?;
    let h = Headers::new();
    for (k, v) in headers {
        h.set(k, v).map_err(|_| Failure::Policy)?;
    }
    let mut init = RequestInit::new();
    init.with_method(method)
        .with_redirect(RequestRedirect::Manual)
        .with_headers(h);
    if let Some(b) = body {
        init.with_body(Some(b.into()));
    }
    let req = Request::new_with_init(url, &init).map_err(|_| Failure::Network)?;
    let mut resp = Fetch::Request(req)
        .send_with_signal(signal)
        .await
        .map_err(|_| Failure::Network)?;
    let status = resp.status_code();
    let out_headers: Vec<(String, String)> = resp
        .headers()
        .entries()
        .map(|(k, v)| (k.to_ascii_lowercase(), v))
        .collect();
    if out_headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .is_some_and(|n| n > cap)
    {
        return Err(Failure::TooLarge);
    }
    let sse = out_headers
        .iter()
        .any(|(k, v)| k == "content-type" && v.starts_with("text/event-stream"));
    let mut stream = resp.stream().map_err(|_| Failure::Network)?;
    let mut out = Vec::new();
    let mut watch = yugate_core::upstream_mcp::SseWatch::default();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| Failure::Network)?;
        if out.len() + chunk.len() > cap {
            return Err(Failure::TooLarge);
        }
        out.extend_from_slice(&chunk);
        // A server may keep an event stream open after answering: stop at the response.
        if sse && watch.push(&chunk) {
            break;
        }
    }
    Ok(Sent {
        resp: HttpResp {
            status,
            headers: out_headers,
            body: out,
        },
    })
}

/// GET a client metadata document (the URL policy ran in the core).
pub async fn fetch_capped(url: &str, cap: usize) -> Result<Vec<u8>, ()> {
    let h = [("Accept".to_owned(), "application/json".to_owned())];
    let sent = send(Method::Get, url, &h, None, cap, DEADLINE_MS)
        .await
        .map_err(|_| ())?;
    if sent.resp.status == 200 {
        Ok(sent.resp.body)
    } else {
        Err(())
    }
}

/// Outbound requests to hosts an upstream chose, checked against the gateway's own names.
pub struct Outbound {
    /// The gateway and admin hostnames (and their subdomains) are never targets.
    pub blocked: Vec<String>,
    /// Test only: `https://host/path` is sent to `<origin>/host/path`.
    pub test_origin: Option<String>,
}

impl Outbound {
    /// The URL to fetch, or `Policy` when it is not allowed.
    pub fn target(&self, url: &str) -> Result<String, Failure> {
        let blocked: Vec<&str> = self.blocked.iter().map(String::as_str).collect();
        // In a test run, plain-http URLs are the harness's own local servers.
        if self.test_origin.is_some() && url.starts_with("http://") {
            return Ok(url.to_owned());
        }
        let parsed = url_policy::check_outbound(url, &blocked).map_err(|_| Failure::Policy)?;
        match &self.test_origin {
            Some(origin) => Ok(format!(
                "{origin}/{}{}{}",
                parsed.host_str().unwrap_or_default(),
                parsed.path(),
                parsed.query().map(|q| format!("?{q}")).unwrap_or_default()
            )),
            None => Ok(parsed.to_string()),
        }
    }

    pub async fn get_json(&self, url: &str) -> Result<Value, ()> {
        let target = self.target(url).map_err(|_| ())?;
        let h = [("Accept".to_owned(), "application/json".to_owned())];
        let sent = send(Method::Get, &target, &h, None, DOC_MAX_BYTES, DEADLINE_MS)
            .await
            .map_err(|_| ())?;
        if sent.resp.status != 200 {
            return Err(());
        }
        serde_json::from_slice(&sent.resp.body).map_err(|_| ())
    }

    pub async fn post_form(&self, req: &FormRequest) -> Result<(u16, Vec<u8>), ()> {
        let target = self.target(&req.url).map_err(|_| ())?;
        let sent = send(
            Method::Post,
            &target,
            &req.headers,
            Some(req.body.clone()),
            DOC_MAX_BYTES,
            DEADLINE_MS,
        )
        .await
        .map_err(|_| ())?;
        Ok((sent.resp.status, sent.resp.body))
    }

    pub async fn post_json(&self, url: &str, body: &Value) -> Result<(u16, Value), ()> {
        let target = self.target(url).map_err(|_| ())?;
        let h = [
            ("Content-Type".to_owned(), "application/json".to_owned()),
            ("Accept".to_owned(), "application/json".to_owned()),
        ];
        let sent = send(
            Method::Post,
            &target,
            &h,
            Some(body.to_string()),
            DOC_MAX_BYTES,
            DEADLINE_MS,
        )
        .await
        .map_err(|_| ())?;
        let doc = serde_json::from_slice(&sent.resp.body).unwrap_or(Value::Null);
        Ok((sent.resp.status, doc))
    }
}
