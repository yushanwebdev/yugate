//! The Workers implementation of the core's [`AsEnv`]: configuration from vars
//! and secrets, D1 for the key/value store, Durable Objects for grants.

use worker::{Env, Error, Result};
use yugate_core::{
    access_jwt::AccessConfig,
    admin::AdminConfig,
    as_server::{AsConfig, AsEnv, Profile},
    b64,
    client::{self, Allowlist},
    connection::Connection,
    grant_token::TokenKeys,
    metadata::Urls,
};

use crate::{
    access::Access,
    aead::Keys as SealKeys,
    d1_kv::D1Kv,
    grant_do::DoGrants,
    outbound::{self, Outbound},
    webcrypto::{SysClock, WebRng},
};

pub struct WorkerEnv {
    pub(crate) cfg: AsConfig,
    pub(crate) kv: D1Kv,
    pub(crate) grants: DoGrants,
    access: Access,
    pub(crate) clock: SysClock,
    pub(crate) rng: WebRng,
    /// The Access application for the admin hostname (absent: admin routes refuse).
    pub(crate) admin_access: Option<Access>,
    pub(crate) admin_cfg: AdminConfig,
    /// Keys that seal upstream credentials (C30); absent: connections cannot hold credentials.
    pub(crate) seal_keys: Option<SealKeys>,
    pub(crate) outbound: Outbound,
    /// Connections seen by the last `bindings` read, by id.
    pub(crate) conns: std::cell::RefCell<std::collections::HashMap<String, Connection>>,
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
    /// `with_allowlist` is true only for the consent routes: nothing else
    /// reads the client allowlist, so other requests skip the query.
    pub async fn load(env: &Env, with_allowlist: bool) -> Result<Self> {
        let gateway = var(env, "GATEWAY_HOST")?;
        let admin = var(env, "ADMIN_HOST")?;
        // The test hooks (ACCESS_CERTS_URL, TEST_CIMD_ORIGIN) replace the Access
        // keys and the CIMD URL policy, so they only work on a local host, even if
        // ENVIRONMENT=test is deployed by mistake.
        let local = gateway.starts_with("localhost:") || gateway.starts_with("127.0.0.1:");
        let test = local && var(env, "ENVIRONMENT").is_ok_and(|e| e == "test");
        let team = var(env, "ACCESS_TEAM_DOMAIN")?;
        let keys = keys(&secret(env, "TOKEN_KEYS")?)
            .ok_or_else(|| Error::RustError("TOKEN_KEYS is malformed".into()))?;
        let csrf_key = b64::decode(&secret(env, "CSRF_KEY")?)
            .filter(|k| k.len() >= 32)
            .ok_or_else(|| Error::RustError("CSRF_KEY is malformed".into()))?;
        let db = env.d1("DB")?;
        let rows = if with_allowlist {
            db.prepare("SELECT host FROM allowed_clients")
                .all()
                .await?
                .results::<serde_json::Value>()?
        } else {
            Vec::new()
        };
        let allowlist = Allowlist::new(rows.iter().filter_map(|r| r["host"].as_str()));
        let certs_url = if test {
            var(env, "ACCESS_CERTS_URL").unwrap_or_else(|_| default_certs(&team))
        } else {
            default_certs(&team)
        };
        let blocked: Vec<String> = [&gateway, &admin]
            .iter()
            .map(|h| h.split(':').next().unwrap_or_default().to_owned())
            .collect();
        // The admin application is a separate Access application with its own
        // audience (T7, C20): refuse to run the admin API if the two are the same,
        // so an assertion minted for the consent page can never open it.
        let consent_aud = var(env, "ACCESS_AUD_CONSENT").ok();
        let admin_aud = var(env, "ACCESS_AUD_ADMIN").ok().filter(|aud| {
            let same = consent_aud.as_deref() == Some(aud.as_str());
            if same {
                worker::console_error!(
                    "ACCESS_AUD_ADMIN equals ACCESS_AUD_CONSENT: admin is disabled"
                );
            }
            !same
        });
        let admin_access = admin_aud.map(|aud| Access {
            cfg: AccessConfig {
                issuer: format!("https://{team}"),
                aud,
                owner_email: var(env, "OWNER_EMAIL").unwrap_or_default(),
            },
            certs_url: certs_url.clone(),
        });
        let seal_keys = secret(env, "UPSTREAM_KEYS").ok().and_then(|raw| {
            let keys = SealKeys::parse(&raw);
            if keys.is_none() {
                worker::console_error!(
                    "UPSTREAM_KEYS is not valid: upstream credentials are unavailable"
                );
            }
            keys
        });
        Ok(Self {
            admin_access,
            admin_cfg: AdminConfig {
                admin_origin: format!("https://{admin}"),
                blocked_hosts: blocked.clone(),
            },
            seal_keys,
            outbound: Outbound {
                blocked,
                test_origin: test
                    .then(|| var(env, "TEST_UPSTREAM_ORIGIN").ok())
                    .flatten(),
            },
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
            grants: DoGrants {
                ns: env.durable_object("GRANT")?,
                db: env.d1("DB")?,
            },
            kv: D1Kv { db },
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
            conns: std::cell::RefCell::default(),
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
            .prepare("SELECT name, version, description FROM profiles WHERE active = 1 AND version = (SELECT MAX(p2.version) FROM profiles p2 WHERE p2.name = profiles.name AND p2.active = 1) ORDER BY name")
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
