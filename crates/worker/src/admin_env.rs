//! The Workers implementation of the core's [`AdminEnv`]: connections in D1,
//! credentials sealed in the connection's Durable Object, discovery and token
//! requests through the outbound wrapper.

use serde_json::Value;
use worker::wasm_bindgen::JsValue;
use yugate_core::{
    admin::{
        AdminConfig, AdminEnv, ClientsView, DcrView, GrantView, Identity, ProfileVersion, Snapshot,
        SnapshotRef, session_fingerprint,
    },
    admin_manage::{ConnBinding, ToolBinding},
    client::{self, DcrClient},
    connection::{Auth, Connection, EraTag, Status},
    envelope::Sealer,
    family::RevokeReason,
    grant_ops::{self, GrantStores},
    grant_token::FamilyId,
    mcp::UpstreamError,
    policy::Trust,
    store::{CasOutcome, CasStore},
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
            client_rejected: false,
            typed_confirmation: None,
            private_source: false,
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
    pub(crate) async fn mark_needs_reauth(
        &self,
        id: &str,
        client_rejected: bool,
    ) -> Result<(), ()> {
        self.kv
            .db
            .prepare(
                "UPDATE connections SET status = 'unauthorized', \
                 doc = CASE WHEN doc = '{}' THEN doc ELSE json_set(doc, '$.needs_reauth', json('true'), '$.status', 'unauthorized', '$.client_rejected', json(?)) END \
                 WHERE id = ?",
            )
            .bind(&[(if client_rejected { "true" } else { "false" }).into(), id.into()])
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

    async fn reseal(&self, c: &Connection) -> Result<bool, ()> {
        let store = self.grants.for_connection(&c.id);
        let cs = self.cred_store(&c.id, &store).ok_or(())?;
        cs.migrate().await.map_err(|_| ())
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

    async fn snapshots(&self, id: &str) -> Result<Vec<Snapshot>, ()> {
        let rows = self
            .kv
            .db
            .prepare(
                "SELECT hash, definition, approved FROM tool_snapshots WHERE connection_id = ?",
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
                let definition: Value = serde_json::from_str(r["definition"].as_str()?).ok()?;
                Some(Snapshot {
                    hash: r["hash"].as_str()?.to_owned(),
                    name: definition["name"].as_str()?.to_owned(),
                    definition,
                    approved: r["approved"].as_i64() == Some(1),
                })
            })
            .collect())
    }

    async fn set_snapshot_approved(
        &self,
        id: &str,
        hash: &str,
        approved: bool,
    ) -> Result<bool, ()> {
        let res = self
            .kv
            .db
            .prepare("UPDATE tool_snapshots SET approved = ? WHERE connection_id = ? AND hash = ?")
            .bind(&[int(u64::from(approved)), id.into(), hash.into()])
            .map_err(|_| ())?
            .run()
            .await
            .map_err(|_| ())?;
        Ok(res
            .meta()
            .ok()
            .flatten()
            .and_then(|m| m.changes)
            .unwrap_or(0)
            == 1)
    }

    async fn profiles(&self) -> Result<Vec<ProfileVersion>, ()> {
        let db = &self.kv.db;
        let all = |q: &'static str| async move {
            db.prepare(q)
                .all()
                .await
                .map_err(|_| ())?
                .results::<Value>()
                .map_err(|_| ())
        };
        let profiles =
            all("SELECT name, version, description, active FROM profiles ORDER BY name, version")
                .await?;
        let conns =
            all("SELECT profile, version, connection_id FROM bindings ORDER BY connection_id")
                .await?;
        let tools = all("SELECT profile, version, connection_id, tool_name, snapshot_hash, constraints FROM binding_tools ORDER BY tool_name").await?;
        Ok(profiles
            .iter()
            .filter_map(|p| {
                let (name, version) = (
                    p["name"].as_str()?,
                    u32::try_from(p["version"].as_u64()?).ok()?,
                );
                let same = |r: &Value| {
                    r["profile"].as_str() == Some(name)
                        && r["version"].as_u64() == Some(u64::from(version))
                };
                let bindings = conns
                    .iter()
                    .filter(|r| same(r))
                    .filter_map(|r| {
                        let cid = r["connection_id"].as_str()?;
                        Some(ConnBinding {
                            connection_id: cid.to_owned(),
                            tools: tools
                                .iter()
                                .filter(|t| same(t) && t["connection_id"].as_str() == Some(cid))
                                .filter_map(|t| {
                                    Some(ToolBinding {
                                        name: t["tool_name"].as_str()?.to_owned(),
                                        hash: t["snapshot_hash"].as_str()?.to_owned(),
                                        constraints: serde_json::from_str(
                                            t["constraints"].as_str().unwrap_or("[]"),
                                        )
                                        .ok()?,
                                    })
                                })
                                .collect(),
                        })
                    })
                    .collect();
                Some(ProfileVersion {
                    name: name.to_owned(),
                    version,
                    description: p["description"].as_str().unwrap_or_default().to_owned(),
                    active: p["active"].as_i64() == Some(1),
                    bindings,
                })
            })
            .collect())
    }

    async fn create_profile(&self, p: &ProfileVersion) -> Result<bool, ()> {
        let db = &self.kv.db;
        let exists = db
            .prepare("SELECT 1 AS x FROM profiles WHERE name = ? AND version = ?")
            .bind(&[p.name.as_str().into(), int(u64::from(p.version))])
            .map_err(|_| ())?
            .first::<Value>(None)
            .await
            .map_err(|_| ())?;
        if exists.is_some() {
            return Ok(false);
        }
        let mut stmts = vec![
            db.prepare(
                "INSERT INTO profiles (name, version, description, active) VALUES (?, ?, ?, ?)",
            )
            .bind(&[
                p.name.as_str().into(),
                int(u64::from(p.version)),
                p.description.as_str().into(),
                int(u64::from(p.active)),
            ])
            .map_err(|_| ())?,
        ];
        for b in &p.bindings {
            stmts.push(
                db.prepare(
                    "INSERT INTO bindings (profile, version, connection_id) VALUES (?, ?, ?)",
                )
                .bind(&[
                    p.name.as_str().into(),
                    int(u64::from(p.version)),
                    b.connection_id.as_str().into(),
                ])
                .map_err(|_| ())?,
            );
            for t in &b.tools {
                let constraints = serde_json::to_string(&t.constraints).map_err(|_| ())?;
                stmts.push(
                    db.prepare("INSERT INTO binding_tools (profile, version, connection_id, tool_name, snapshot_hash, constraints) VALUES (?, ?, ?, ?, ?, ?)")
                        .bind(&[
                            p.name.as_str().into(),
                            int(u64::from(p.version)),
                            b.connection_id.as_str().into(),
                            t.name.as_str().into(),
                            t.hash.as_str().into(),
                            constraints.as_str().into(),
                        ])
                        .map_err(|_| ())?,
                );
            }
        }
        db.batch(stmts).await.map_err(|_| ())?;
        Ok(true)
    }

    async fn set_profile_active(&self, name: &str, version: u32, active: bool) -> Result<bool, ()> {
        let res = self
            .kv
            .db
            .prepare("UPDATE profiles SET active = ? WHERE name = ? AND version = ?")
            .bind(&[int(u64::from(active)), name.into(), int(u64::from(version))])
            .map_err(|_| ())?
            .run()
            .await
            .map_err(|_| ())?;
        Ok(res
            .meta()
            .ok()
            .flatten()
            .and_then(|m| m.changes)
            .unwrap_or(0)
            == 1)
    }

    async fn clients(&self) -> Result<ClientsView, ()> {
        let db = &self.kv.db;
        let hosts = db
            .prepare("SELECT host FROM allowed_clients ORDER BY host")
            .all()
            .await
            .map_err(|_| ())?
            .results::<Value>()
            .map_err(|_| ())?;
        let dcr = db
            .prepare(
                "SELECT key, value FROM kv WHERE key LIKE 'client:dcr-%' ORDER BY json_extract(value, '$.approved'), key LIMIT 200",
            )
            .all()
            .await
            .map_err(|_| ())?
            .results::<Value>()
            .map_err(|_| ())?;
        Ok(ClientsView {
            allowed_hosts: hosts
                .iter()
                .filter_map(|r| r["host"].as_str().map(str::to_owned))
                .collect(),
            dcr: dcr
                .iter()
                .filter_map(|r| {
                    let c: DcrClient = serde_json::from_str(r["value"].as_str()?).ok()?;
                    Some(DcrView {
                        client_id: r["key"].as_str()?.strip_prefix("client:")?.to_owned(),
                        client_name: c.client_name,
                        redirect_uris: c.redirect_uris,
                        approved: c.approved,
                    })
                })
                .collect(),
        })
    }

    async fn set_host_allowed(&self, host: &str, allowed: bool) -> Result<(), ()> {
        let q = if allowed {
            "INSERT OR IGNORE INTO allowed_clients (host) VALUES (?)"
        } else {
            "DELETE FROM allowed_clients WHERE host = ?"
        };
        self.kv
            .db
            .prepare(q)
            .bind(&[host.into()])
            .map_err(|_| ())?
            .run()
            .await
            .map(|_| ())
            .map_err(|_| ())
    }

    async fn set_dcr_approved(&self, client_id: &str, approved: bool) -> Result<bool, ()> {
        let key = client::dcr_key(client_id);
        for _ in 0..3 {
            let Some(row) = self.kv.get(&key).await.map_err(|_| ())? else {
                return Ok(false);
            };
            let mut c: DcrClient = serde_json::from_slice(&row.value).map_err(|_| ())?;
            c.approved = approved;
            let value = serde_json::to_vec(&c).map_err(|_| ())?;
            if matches!(
                self.kv
                    .compare_and_swap(&key, Some(row.version), value)
                    .await
                    .map_err(|_| ())?,
                CasOutcome::Written(_)
            ) {
                return Ok(true);
            }
        }
        Err(())
    }

    async fn grants(&self) -> Result<Vec<GrantView>, ()> {
        let rows = self
            .kv
            .db
            .prepare("SELECT id, client_id, profile, version, created_at FROM grants ORDER BY created_at DESC LIMIT 200")
            .all()
            .await
            .map_err(|_| ())?
            .results::<Value>()
            .map_err(|_| ())?;
        let mut out = Vec::new();
        for r in &rows {
            let (Some(id), Some(fid)) =
                (r["id"].as_str(), r["id"].as_str().and_then(FamilyId::parse))
            else {
                continue;
            };
            // A read error is not "revoked": show it as unknown, never as safe.
            let read = grant_ops::get(&self.grants.for_family(&fid)).await;
            let family = read.as_ref().ok().cloned().flatten();
            out.push(GrantView {
                id: id.to_owned(),
                client_id: r["client_id"].as_str().unwrap_or_default().to_owned(),
                profile: r["profile"].as_str().unwrap_or_default().to_owned(),
                version: u32::try_from(r["version"].as_u64().unwrap_or(0)).unwrap_or(0),
                created_at: r["created_at"].as_u64().unwrap_or(0),
                last_used_at: family.as_ref().map_or(0, |f| f.last_used_at.0),
                status: match (&read, &family) {
                    (Err(_), _) => "unknown",
                    (_, Some(f)) if !f.is_revoked() => "active",
                    _ => "revoked",
                }
                .to_owned(),
            });
        }
        Ok(out)
    }

    async fn revoke_grant(&self, id: &str) -> Result<bool, ()> {
        let fid = FamilyId::parse(id).ok_or(())?;
        let store = self.grants.for_family(&fid);
        if grant_ops::get(&store).await.map_err(|_| ())?.is_none() {
            return Ok(false);
        }
        grant_ops::revoke(&store, &self.clock, RevokeReason::AdminRevoked)
            .await
            .map_err(|_| ())?;
        Ok(true)
    }

    async fn audit(&self, before: Option<u64>, limit: u32) -> Result<Vec<Value>, ()> {
        let rows = self
            .kv
            .db
            .prepare(
                "SELECT id, call_id, phase, at_ms, grant_id, client_id, profile, profile_version, tool, \
                 connection_id, args_bytes, args_digest, outcome, result_bytes, result_digest \
                 FROM audit WHERE id < ? ORDER BY id DESC LIMIT ?",
            )
            .bind(&[
                before.map_or(JsValue::from_f64(9e15), int),
                int(u64::from(limit)),
            ])
            .map_err(|_| ())?
            .all()
            .await
            .map_err(|_| ())?
            .results::<Value>()
            .map_err(|_| ())?;
        Ok(rows
            .into_iter()
            .map(|mut r| {
                if let Some(o) = r["outcome"]
                    .as_str()
                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                {
                    r["outcome"] = o;
                }
                r
            })
            .collect())
    }
}
