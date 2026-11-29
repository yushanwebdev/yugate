//! The Workers implementation of the core's [`AdminEnv`]: connections in D1,
//! credentials sealed in the connection's Durable Object, discovery and token
//! requests through the outbound wrapper.

use serde_json::Value;
use worker::wasm_bindgen::JsValue;
use yugate_core::{
    admin::{AdminConfig, AdminEnv, Identity, SnapshotRef, session_fingerprint},
    connection::{Auth, Connection, EraTag, Status},
    envelope::Sealer,
    mcp::UpstreamError,
    policy::Trust,
    upstream_creds::CredStore,
    upstream_mcp::{Era, Listing},
    upstream_oauth::{ClientReg, FormRequest, TokenSet},
};

use crate::{
    d1_kv::D1Kv,
    env::WorkerEnv,
    grant_do::DoStore,
    upstream::with_client,
    webcrypto::{SysClock, WebRng},
};

fn int(n: u64) -> JsValue {
    JsValue::from_f64(n as f64)
}

fn trust_str(t: Trust) -> &'static str {
    match t {
        Trust::Trusted => "trusted",
        Trust::Untrusted => "untrusted",
    }
}

/// A connection from a D1 row: the JSON document when there is one, else the
/// columns (rows seeded by hand have no document). The `status` column wins.
pub fn connection_from_row(r: &Value) -> Option<Connection> {
    let status = Status::parse(r["status"].as_str()?)?;
    // `'{}'` is the default for rows seeded by hand (M3): they carry no credentials.
    // A document that is anything else and does not parse is corrupt, and the row is
    // skipped rather than quietly becoming a credential-less active connection.
    let doc = r["doc"].as_str().unwrap_or("{}");
    let from_doc = if doc.trim() == "{}" {
        None
    } else {
        Some(serde_json::from_str::<Connection>(doc).ok()?)
    };
    let mut c = match from_doc {
        Some(c) => c,
        None => Connection {
            id: r["id"].as_str().or_else(|| r["cid"].as_str())?.to_owned(),
            alias: r["alias"].as_str()?.to_owned(),
            url: r["url"].as_str()?.to_owned(),
            trust: if r["trust"].as_str() == Some("trusted") {
                Trust::Trusted
            } else {
                Trust::Untrusted
            },
            ttl_ms: r["ttl_ms"].as_u64().unwrap_or(60_000),
            status,
            auth: Auth::None,
            scopes: vec![],
            pin: None,
            client_id: None,
            client_method: None,
            era: None,
            needs_reauth: false,
            typed_confirmation: None,
        },
    };
    c.status = status;
    Some(c)
}

impl WorkerEnv {
    fn cred_store<'a>(
        &'a self,
        id: &'a str,
        store: &'a DoStore,
    ) -> Option<CredStore<'a, DoStore, crate::aead::Keys, WebRng>> {
        let keys = self.seal_keys.as_ref()?;
        Some(CredStore {
            store,
            sealer: Sealer {
                aead: keys,
                rng: &self.rng,
                active_key: &keys.active,
            },
            connection_id: id,
        })
    }

    /// The refresh token was refused: the owner has to authorize again.
    pub(crate) async fn mark_needs_reauth(&self, id: &str) -> Result<(), ()> {
        self.kv
            .db
            .prepare(
                "UPDATE connections SET status = 'unauthorized', \
                 doc = CASE WHEN doc = '{}' THEN doc ELSE json_set(doc, '$.needs_reauth', json('true'), '$.status', 'unauthorized') END \
                 WHERE id = ?",
            )
            .bind(&[id.into()])
            .map_err(|_| ())?
            .run()
            .await
            .map(|_| ())
            .map_err(|_| ())
    }

    /// Cache the upstream's protocol era on the connection (hand-seeded rows keep probing).
    pub(crate) async fn remember_era(&self, conn: &Connection, era: Era) {
        let tag = EraTag::from(era);
        if conn.era == Some(tag) {
            return;
        }
        let name = match tag {
            EraTag::Modern => "modern",
            EraTag::Legacy => "legacy",
        };
        if let Ok(q) = self
            .kv
            .db
            .prepare("UPDATE connections SET doc = json_set(doc, '$.era', ?) WHERE id = ? AND doc != '{}'")
            .bind(&[name.into(), conn.id.as_str().into()])
        {
            let _ = q.run().await;
        }
    }
}

impl AdminEnv for WorkerEnv {
    type Kv = D1Kv;
    type R = WebRng;
    type Clk = SysClock;

    fn config(&self) -> &AdminConfig {
        &self.admin_cfg
    }
    fn kv(&self) -> &D1Kv {
        &self.kv
    }
    fn rng(&self) -> &WebRng {
        &self.rng
    }
    fn clock(&self) -> &SysClock {
        &self.clock
    }

    async fn verify_access(&self, jwt: &str) -> Option<Identity> {
        let email = self.admin_access.as_ref()?.identity(jwt).await?;
        Some(Identity {
            email,
            session: session_fingerprint(jwt),
        })
    }

    async fn list_connections(&self) -> Result<Vec<Connection>, ()> {
        let rows = self
            .kv
            .db
            .prepare(
                "SELECT id, alias, url, trust, ttl_ms, status, doc FROM connections ORDER BY alias",
            )
            .all()
            .await
            .map_err(|_| ())?
            .results::<Value>()
            .map_err(|_| ())?;
        Ok(rows.iter().filter_map(connection_from_row).collect())
    }

    async fn get_connection(&self, id: &str) -> Result<Option<Connection>, ()> {
        let row = self
            .kv
            .db
            .prepare(
                "SELECT id, alias, url, trust, ttl_ms, status, doc FROM connections WHERE id = ?",
            )
            .bind(&[id.into()])
            .map_err(|_| ())?
            .first::<Value>(None)
            .await
            .map_err(|_| ())?;
        Ok(row.as_ref().and_then(connection_from_row))
    }

    async fn put_connection(&self, c: &Connection) -> Result<(), ()> {
        let doc = serde_json::to_string(c).map_err(|_| ())?;
        self.kv
            .db
            .prepare(
                "INSERT INTO connections (id, alias, url, trust, ttl_ms, status, doc) VALUES (?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (id) DO UPDATE SET url = excluded.url, trust = excluded.trust, \
                 ttl_ms = excluded.ttl_ms, status = excluded.status, doc = excluded.doc",
            )
            .bind(&[
                c.id.as_str().into(),
                c.alias.as_str().into(),
                c.url.as_str().into(),
                trust_str(c.trust).into(),
                int(c.ttl_ms),
                c.status.as_str().into(),
                doc.as_str().into(),
            ])
            .map_err(|_| ())?
            .run()
            .await
            .map(|_| ())
            .map_err(|_| ())
    }

    async fn transition_connection(&self, c: &Connection, from: Status) -> Result<bool, ()> {
        let doc = serde_json::to_string(c).map_err(|_| ())?;
        let r = self
            .kv
            .db
            .prepare(
                "UPDATE connections SET url = ?, trust = ?, ttl_ms = ?, status = ?, doc = ? \
                 WHERE id = ? AND status = ?",
            )
            .bind(&[
                c.url.as_str().into(),
                trust_str(c.trust).into(),
                int(c.ttl_ms),
                c.status.as_str().into(),
                doc.as_str().into(),
                c.id.as_str().into(),
                from.as_str().into(),
            ])
            .map_err(|_| ())?
            .run()
            .await
            .map_err(|_| ())?;
        let changed = r
            .meta()
            .map_err(|_| ())?
            .and_then(|m| m.changes)
            .unwrap_or(0);
        Ok(changed > 0)
    }

    async fn delete_connection(&self, id: &str) -> Result<(), ()> {
        let db = &self.kv.db;
        let mut stmts = Vec::new();
        for table in ["binding_tools", "bindings", "tool_snapshots"] {
            stmts.push(
                db.prepare(format!("DELETE FROM {table} WHERE connection_id = ?"))
                    .bind(&[id.into()])
                    .map_err(|_| ())?,
            );
        }
        stmts.push(
            db.prepare("DELETE FROM connections WHERE id = ?")
                .bind(&[id.into()])
                .map_err(|_| ())?,
        );
        db.batch(stmts).await.map_err(|_| ())?;
        // The credentials go last: a failure here leaves an unreachable sealed record, not a live connection.
        self.grants.for_connection(id).wipe().await.map_err(|_| ())
    }

    async fn fetch_json(&self, url: &str) -> Result<Value, ()> {
        self.outbound.get_json(url).await
    }

    async fn post_form(&self, req: &FormRequest) -> Result<(u16, Vec<u8>), ()> {
        self.outbound.post_form(req).await
    }

    async fn post_json(&self, url: &str, body: &Value) -> Result<(u16, Value), ()> {
        self.outbound.post_json(url, body).await
    }

    async fn client_reg(&self, c: &Connection) -> Result<Option<ClientReg>, ()> {
        let store = self.grants.for_connection(&c.id);
        let cs = self.cred_store(&c.id, &store).ok_or(())?;
        cs.client().await.map_err(|_| ())
    }

    async fn save_client(&self, id: &str, reg: &ClientReg) -> Result<(), ()> {
        let store = self.grants.for_connection(id);
        let cs = self.cred_store(id, &store).ok_or(())?;
        cs.put_client(reg).await.map_err(|_| ())
    }

    async fn save_tokens(&self, id: &str, t: &TokenSet) -> Result<(), ()> {
        let store = self.grants.for_connection(id);
        let cs = self.cred_store(id, &store).ok_or(())?;
        cs.put_tokens(t).await.map_err(|_| ())
    }

    async fn list_upstream(&self, c: &Connection) -> Result<Listing, UpstreamError> {
        let listing = with_client!(self, c, |client| client.list_tools(None).await)?;
        self.remember_era(c, listing.era).await;
        Ok(listing)
    }

    async fn known_snapshots(&self, id: &str) -> Result<Vec<SnapshotRef>, ()> {
        let rows = self
            .kv
            .db
            .prepare(
                "SELECT hash, json_extract(definition, '$.name') AS name, approved \
                 FROM tool_snapshots WHERE connection_id = ?",
            )
            .bind(&[id.into()])
            .map_err(|_| ())?
            .all()
            .await
            .map_err(|_| ())?
            .results::<Value>()
            .map_err(|_| ())?;
        Ok(rows
            .iter()
            .filter_map(|r| {
                Some(SnapshotRef {
                    hash: r["hash"].as_str()?.to_owned(),
                    name: r["name"].as_str()?.to_owned(),
                    approved: r["approved"].as_i64() == Some(1),
                })
            })
            .collect())
    }

    async fn add_snapshots(&self, id: &str, new: &[(String, Value)]) -> Result<(), ()> {
        let db = &self.kv.db;
        let mut stmts = Vec::new();
        for (hash, def) in new {
            stmts.push(
                db.prepare(
                    "INSERT OR IGNORE INTO tool_snapshots (connection_id, hash, definition, approved) VALUES (?, ?, ?, 0)",
                )
                .bind(&[id.into(), hash.as_str().into(), def.to_string().as_str().into()])
                .map_err(|_| ())?,
            );
        }
        db.batch(stmts).await.map_err(|_| ())?;
        Ok(())
    }
}
