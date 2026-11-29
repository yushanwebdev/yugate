//! The upstream MCP transport (E14): one POST to the connection's endpoint
//! through the outbound wrapper (redirects refused, byte cap, deadline), with
//! the credential refresh glue the core's token manager needs.

use serde_json::Value;
use worker::{Delay, Method};
use yugate_core::{
    result_policy::HARD_MAX_BYTES,
    upstream_creds::Refresher,
    upstream_mcp::{HttpResp, SendError, Transport},
    upstream_oauth::FormRequest,
};

use crate::{
    env::WorkerEnv,
    outbound::{self, Failure},
};

const DEADLINE_MS: u64 = 10_000;

pub struct WorkerTransport {
    /// Already through the URL policy (and the test rewrite).
    pub url: String,
}

impl Transport for WorkerTransport {
    async fn post(
        &self,
        headers: &[(String, String)],
        body: &Value,
    ) -> Result<HttpResp, SendError> {
        outbound::send(
            Method::Post,
            &self.url,
            headers,
            Some(body.to_string()),
            HARD_MAX_BYTES,
            DEADLINE_MS,
        )
        .await
        .map(|s| s.resp)
        .map_err(|f| match f {
            Failure::Timeout => SendError::Timeout,
            Failure::TooLarge => SendError::TooLarge,
            Failure::Policy | Failure::Network => SendError::Unavailable,
        })
    }
}

/// Token refreshes for one connection.
pub struct ConnRefresher<'a> {
    pub env: &'a WorkerEnv,
    pub id: &'a str,
}

impl Refresher for ConnRefresher<'_> {
    async fn post_form(&self, req: &FormRequest) -> Result<(u16, Vec<u8>), ()> {
        self.env.outbound.post_form(req).await
    }

    async fn sleep_ms(&self, ms: u64) {
        Delay::from(std::time::Duration::from_millis(ms)).await;
    }

    async fn flag_reauth(&self, client_rejected: bool) {
        let _ = self.env.mark_needs_reauth(self.id, client_rejected).await;
    }
}

/// Build a client for one connection (transport to its pinned endpoint,
/// sealed credentials, single-flight refresh) and evaluate `$body` with it.
/// A macro because the client borrows several locals built here. Must be used
/// in a function returning `Result<_, UpstreamError>`.
macro_rules! with_client {
    ($env:expr, $conn:expr, |$client:ident| $body:expr) => {{
        let env: &$crate::env::WorkerEnv = $env;
        let conn: &::yugate_core::connection::Connection = $conn;
        // C39 at send time: a connection that carries credentials talks only to its
        // pinned origin, whatever the stored url says.
        if conn.auth != ::yugate_core::connection::Auth::None
            && !conn
                .pin
                .as_ref()
                .is_some_and(|p| ::yugate_core::upstream_pin::is_pinned_origin(p, &conn.url))
        {
            return Err(::yugate_core::mcp::UpstreamError::Unavailable);
        }
        let keys = env
            .seal_keys
            .as_ref()
            .ok_or(::yugate_core::mcp::UpstreamError::Unavailable)?;
        let url = env
            .outbound
            .target(&conn.url)
            .map_err(|_| ::yugate_core::mcp::UpstreamError::Unavailable)?;
        let store = env.grants.for_connection(&conn.id);
        let refresher = $crate::upstream::ConnRefresher { env, id: &conn.id };
        let pin = if conn.auth == ::yugate_core::connection::Auth::None {
            None
        } else {
            conn.pin.as_ref()
        };
        let mgr = ::yugate_core::upstream_creds::TokenManager::new(
            ::yugate_core::upstream_creds::CredStore {
                store: &store,
                sealer: ::yugate_core::envelope::Sealer {
                    aead: keys,
                    rng: &env.rng,
                    active_key: &keys.active,
                },
                connection_id: &conn.id,
            },
            pin,
            &env.clock,
            &refresher,
        );
        let transport = $crate::upstream::WorkerTransport { url };
        let $client = ::yugate_core::upstream_mcp::Client {
            transport: &transport,
            creds: &mgr,
        };
        $body
    }};
}
pub(crate) use with_client;
