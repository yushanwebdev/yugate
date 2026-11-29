//! Cloudflare Access assertion check for the consent application (C22).
//! Claims are checked by the core; the RS256 signature by Web Crypto against
//! the team's published keys, cached per isolate.

use std::cell::RefCell;

use worker::{Date, Fetch, Url};
use yugate_core::access_jwt::{self, AccessConfig};

use crate::webcrypto;

const TTL_MS: u64 = 10 * 60 * 1000;
const MIN_REFETCH_MS: u64 = 60 * 1000;

struct Certs {
    fetched_ms: u64,
    keys: Vec<(String, serde_json::Value)>,
}

thread_local! {
    static CERTS: RefCell<Option<Certs>> = const { RefCell::new(None) };
}

pub struct Access {
    pub cfg: AccessConfig,
    pub certs_url: String,
}

impl Access {
    pub async fn verify(&self, jwt: &str) -> bool {
        let Ok(parsed) = access_jwt::parse(jwt) else {
            return false;
        };
        let now_ms = Date::now().as_millis();
        if access_jwt::check_claims(&parsed, &self.cfg, (now_ms / 1000) as i64).is_err() {
            return false;
        }
        let Some(jwk) = self.key_for(&parsed.kid, now_ms).await else {
            return false;
        };
        webcrypto::rs256_verify(&parsed.kid, &jwk, &parsed.signing_input, &parsed.signature)
            .await
            .unwrap_or(false)
    }

    async fn key_for(&self, kid: &str, now_ms: u64) -> Option<serde_json::Value> {
        let find = |kid: &str| {
            CERTS.with(|c| {
                c.borrow().as_ref().and_then(|c| {
                    c.keys
                        .iter()
                        .find(|(k, _)| k == kid)
                        .map(|(_, v)| v.clone())
                })
            })
        };
        let age = CERTS.with(|c| {
            c.borrow()
                .as_ref()
                .map(|c| now_ms.saturating_sub(c.fetched_ms))
        });
        let stale = age.is_none_or(|a| a >= TTL_MS);
        if let (false, Some(k)) = (stale, find(kid)) {
            return Some(k);
        }
        // Refetch when stale, or when an unknown kid appears (key rotation),
        // but never more than once a minute: a flood of bad kids costs nothing.
        if age.is_none_or(|a| a >= MIN_REFETCH_MS) {
            self.refresh(now_ms).await?;
        }
        find(kid)
    }

    async fn refresh(&self, now_ms: u64) -> Option<()> {
        let url = Url::parse(&self.certs_url).ok()?;
        let mut resp = Fetch::Url(url).send().await.ok()?;
        if resp.status_code() != 200 {
            return None;
        }
        let body: serde_json::Value = resp.json().await.ok()?;
        let keys: Vec<(String, serde_json::Value)> = body["keys"]
            .as_array()?
            .iter()
            .filter(|k| k["kty"] == "RSA")
            .filter_map(|k| Some((k["kid"].as_str()?.to_owned(), k.clone())))
            .collect();
        if keys.is_empty() {
            return None;
        }
        webcrypto::clear_key_cache();
        CERTS.with(|c| {
            *c.borrow_mut() = Some(Certs {
                fetched_ms: now_ms,
                keys,
            })
        });
        Some(())
    }
}
