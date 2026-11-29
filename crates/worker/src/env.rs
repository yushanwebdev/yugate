//! The Workers implementation of the core's [`AsEnv`]: configuration from vars
//! and secrets, D1 for the key/value store, Durable Objects for grants.

use worker::{Env, Error, Result};
use yugate_core::{
    access_jwt::AccessConfig,
    as_server::{AsConfig, AsEnv, Profile},
    b64,
    client::{self, Allowlist},
    grant_token::TokenKeys,
    metadata::Urls,
};

use crate::{
    access::Access,
    d1_kv::D1Kv,
    grant_do::DoGrants,
    outbound,
    webcrypto::{SysClock, WebRng},
};

pub struct WorkerEnv {
    cfg: AsConfig,
    kv: D1Kv,
    grants: DoGrants,
    access: Access,
    clock: SysClock,
    rng: WebRng,
    /// Test-only: where client metadata documents are fetched from instead of
    /// the client's own host. Honoured only when `ENVIRONMENT` is `test`.
    test_cimd_origin: Option<String>,
}

fn var(env: &Env, name: &str) -> Result<String> {
    Ok(env.var(name)?.to_string())
}

fn secret(env: &Env, name: &str) -> Result<String> {
    Ok(env.secret(name)?.to_string())
}

fn keys(raw: &str) -> Option<TokenKeys> {
    let v: serde_json::Value = serde_json::from_str(raw).ok()?;
    let active = v["active"].as_str()?;
    let keys = v["keys"]
        .as_object()?
        .iter()
        .map(|(k, v)| Some((k.clone(), b64::decode(v.as_str()?)?)))
        .collect::<Option<Vec<_>>>()?;
    TokenKeys::new(active, keys)
}

impl WorkerEnv {
    pub async fn load(env: &Env) -> Result<Self> {
        let gateway = var(env, "GATEWAY_HOST")?;
        let admin = var(env, "ADMIN_HOST")?;
        let test = var(env, "ENVIRONMENT").is_ok_and(|e| e == "test");
        let team = var(env, "ACCESS_TEAM_DOMAIN")?;
        let keys = keys(&secret(env, "TOKEN_KEYS")?)
            .ok_or_else(|| Error::RustError("TOKEN_KEYS is malformed".into()))?;
        let csrf_key = b64::decode(&secret(env, "CSRF_KEY")?)
            .filter(|k| k.len() >= 32)
            .ok_or_else(|| Error::RustError("CSRF_KEY is malformed".into()))?;
        let db = env.d1("DB")?;
        let rows = db
            .prepare("SELECT host FROM allowed_clients")
            .all()
            .await?
            .results::<serde_json::Value>()?;
        let allowlist = Allowlist::new(rows.iter().filter_map(|r| r["host"].as_str()));
        let certs_url = if test {
            var(env, "ACCESS_CERTS_URL").unwrap_or_else(|_| default_certs(&team))
        } else {
            default_certs(&team)
        };
        Ok(Self {
            cfg: AsConfig {
                urls: Urls::new(&gateway),
                keys,
                csrf_key,
                allowlist,
                blocked_hosts: [&gateway, &admin]
                    .iter()
                    .map(|h| h.split(':').next().unwrap_or_default().to_owned())
                    .collect(),
            },
            kv: D1Kv { db },
            grants: DoGrants {
                ns: env.durable_object("GRANT")?,
            },
            access: Access {
                cfg: AccessConfig {
                    issuer: format!("https://{team}"),
                    aud: var(env, "ACCESS_AUD_CONSENT")?,
                    owner_email: var(env, "OWNER_EMAIL")?,
                },
                certs_url,
            },
            clock: SysClock,
            rng: WebRng,
            test_cimd_origin: test.then(|| var(env, "TEST_CIMD_ORIGIN").ok()).flatten(),
        })
    }
}

fn default_certs(team: &str) -> String {
    format!("https://{team}/cdn-cgi/access/certs")
}

impl AsEnv for WorkerEnv {
    type Kv = D1Kv;
    type Grants = DoGrants;
    type Clk = SysClock;
    type R = WebRng;

    fn config(&self) -> &AsConfig {
        &self.cfg
    }
    fn kv(&self) -> &D1Kv {
        &self.kv
    }
    fn grants(&self) -> &DoGrants {
        &self.grants
    }
    fn clock(&self) -> &SysClock {
        &self.clock
    }
    fn rng(&self) -> &WebRng {
        &self.rng
    }

    async fn verify_access(&self, jwt: &str) -> bool {
        self.access.verify(jwt).await
    }

    async fn fetch_cimd(&self, url: &str) -> std::result::Result<Vec<u8>, ()> {
        let target = match (&self.test_cimd_origin, worker::Url::parse(url)) {
            (Some(origin), Ok(u)) => format!("{origin}{}", u.path()),
            _ => url.to_owned(),
        };
        outbound::fetch_capped(&target, client::CIMD_MAX_BYTES).await
    }

    async fn profiles(&self) -> std::result::Result<Vec<Profile>, ()> {
        let rows = self
            .kv
            .db
            .prepare("SELECT name, version, description FROM profiles WHERE active = 1 ORDER BY name, version")
            .all()
            .await
            .map_err(|_| ())?
            .results::<serde_json::Value>()
            .map_err(|_| ())?;
        Ok(rows
            .iter()
            .filter_map(|r| {
                Some(Profile {
                    name: r["name"].as_str()?.to_owned(),
                    version: u32::try_from(r["version"].as_u64()?).ok()?,
                    description: r["description"].as_str().unwrap_or_default().to_owned(),
                })
            })
            .collect())
    }
}
