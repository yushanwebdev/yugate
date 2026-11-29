//! The Workers implementation of the core's [`McpEnv`]: bearer checks through
//! the grant Durable Object, profile bindings from D1, audit rows in D1, and
//! upstream calls through [`crate::upstream`].

use std::collections::HashMap;

use serde_json::Value;
use worker::wasm_bindgen::JsValue;
use yugate_core::{
    audit::AuditRecord,
    clock::{Clock, UnixMillis},
    grant_ops::GrantStores,
    grant_token::FamilyId,
    mcp::{self, AuthOutcome, McpEnv, Principal, UpstreamError},
    metadata::Urls,
    naming::Alias,
    policy::{AllowedTool, BindingView, Constraint, Trust},
    ratelimit,
    result_policy::ResultPolicy,
    rng::Rng,
    upstream_mcp::ToolCall,
};

use crate::env::WorkerEnv;

/// Requests per grant per minute.
const RATE_LIMIT: u32 = 240;

fn int(n: u64) -> JsValue {
    JsValue::from_f64(n as f64)
}

fn opt_text(s: Option<&str>) -> JsValue {
    s.map_or(JsValue::NULL, JsValue::from_str)
}

impl McpEnv for WorkerEnv {
    fn urls(&self) -> &Urls {
        &self.cfg.urls
    }

    fn allowed_origins(&self) -> &[String] {
        &[]
    }

    fn now(&self) -> UnixMillis {
        self.clock.now()
    }

    fn new_call_id(&self) -> String {
        yugate_core::b64::encode(&self.rng.bytes::<12>())
    }

    async fn authenticate(&self, bearer: &str) -> AuthOutcome {
        let url = self.cfg.urls.mcp();
        let out =
            mcp::authenticate_bearer(&self.cfg.keys, &self.grants, &self.clock, &url, bearer).await;
        let AuthOutcome::Ok(p) = out else { return out };
        // A grant whose profile version was deleted or deactivated fails closed.
        let row = self
            .kv
            .db
            .prepare("SELECT 1 AS ok FROM profiles WHERE name = ? AND version = ? AND active = 1")
            .bind(&[p.profile.as_str().into(), int(u64::from(p.profile_version))]);
        match row {
            Ok(q) => match q.first::<Value>(None).await {
                Ok(Some(_)) => AuthOutcome::Ok(p),
                Ok(None) => AuthOutcome::Invalid,
                Err(_) => AuthOutcome::Unavailable,
            },
            Err(_) => AuthOutcome::Unavailable,
        }
    }

    async fn bindings(&self, p: &Principal) -> Result<Vec<BindingView>, ()> {
        let q = "SELECT c.id AS cid, c.alias, c.url, c.trust, c.ttl_ms, c.result_policy, c.status, c.doc, \
                        t.tool_name, t.constraints, s.hash, s.definition, s.approved \
                 FROM bindings b \
                 JOIN connections c ON c.id = b.connection_id AND c.status = 'active' \
                 JOIN binding_tools t ON t.profile = b.profile AND t.version = b.version \
                                     AND t.connection_id = b.connection_id \
                 JOIN tool_snapshots s ON s.connection_id = t.connection_id AND s.hash = t.snapshot_hash \
                 WHERE b.profile = ? AND b.version = ? \
                 ORDER BY c.alias, t.tool_name";
        let rows = self
            .kv
            .db
            .prepare(q)
            .bind(&[p.profile.as_str().into(), int(u64::from(p.profile_version))])
            .map_err(|_| ())?
            .all()
            .await
            .map_err(|_| ())?
            .results::<Value>()
            .map_err(|_| ())?;

        let mut out: Vec<BindingView> = Vec::new();
        let mut conns = HashMap::new();
        for r in &rows {
            let (Some(cid), Some(alias), Some(url)) = (
                r["cid"].as_str(),
                r["alias"].as_str().and_then(|a| Alias::new(a).ok()),
                r["url"].as_str(),
            ) else {
                continue;
            };
            // Unparseable rows are left out: fail closed.
            let (Some(name), Some(hash)) = (r["tool_name"].as_str(), r["hash"].as_str()) else {
                continue;
            };
            let Ok(definition) =
                serde_json::from_str::<Value>(r["definition"].as_str().unwrap_or(""))
            else {
                continue;
            };
            let Ok(constraints) =
                serde_json::from_str::<Vec<Constraint>>(r["constraints"].as_str().unwrap_or("[]"))
            else {
                continue;
            };
            let tool = AllowedTool {
                name: name.to_owned(),
                approved_hash: hash.to_owned(),
                definition,
                snapshot_approved: r["approved"].as_i64() == Some(1),
                constraints,
            };
            if let Some(c) = crate::admin_env::connection_from_row(r) {
                conns.insert(cid.to_owned(), c);
            }
            let _ = url;
            if let Some(b) = out.iter_mut().find(|b| b.connection_id == cid) {
                b.tools.push(tool);
                continue;
            }
            out.push(BindingView {
                alias,
                connection_id: cid.to_owned(),
                trust: if r["trust"].as_str() == Some("trusted") {
                    Trust::Trusted
                } else {
                    Trust::Untrusted
                },
                result_policy: serde_json::from_str::<ResultPolicy>(
                    r["result_policy"].as_str().unwrap_or("{}"),
                )
                .unwrap_or_default(),
                ttl_ms: r["ttl_ms"].as_u64().unwrap_or(60_000),
                tools: vec![tool],
            });
        }
        *self.conns.borrow_mut() = conns;
        Ok(out)
    }

    async fn rate_limit(&self, p: &Principal) -> bool {
        let Some(id) = FamilyId::parse(&p.grant) else {
            return false;
        };
        let store = self.grants.for_family(&id);
        ratelimit::hit(&store, &self.clock, "mcp", RATE_LIMIT, 60)
            .await
            .unwrap_or(false)
    }

    async fn audit(&self, rec: &AuditRecord) -> Result<(), ()> {
        let phase = match rec.phase {
            yugate_core::audit::Phase::Intent => "intent",
            yugate_core::audit::Phase::Result => "result",
        };
        let outcome = rec
            .outcome
            .as_ref()
            .map(|o| serde_json::to_string(o).unwrap_or_default());
        self.kv
            .db
            .prepare(
                "INSERT INTO audit (call_id, phase, at_ms, grant_id, client_id, profile, profile_version, \
                 tool, connection_id, args_bytes, args_digest, outcome, result_bytes, result_digest) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&[
                rec.call_id.as_str().into(),
                phase.into(),
                int(rec.at.0),
                rec.grant.as_str().into(),
                rec.client_id.as_str().into(),
                rec.profile.as_str().into(),
                int(u64::from(rec.profile_version)),
                rec.tool.as_str().into(),
                opt_text(rec.connection_id.as_deref()),
                int(rec.args_bytes as u64),
                rec.args_digest.as_str().into(),
                opt_text(outcome.as_deref()),
                rec.result_bytes.map_or(JsValue::NULL, |n| int(n as u64)),
                opt_text(rec.result_digest.as_deref()),
            ])
            .map_err(|_| ())?
            .run()
            .await
            .map(|_| ())
            .map_err(|_| ())
    }

    async fn call_upstream(
        &self,
        binding: &BindingView,
        tool: &str,
        arguments: &Value,
    ) -> Result<Value, UpstreamError> {
        let conn = self
            .conns
            .borrow()
            .get(&binding.connection_id)
            .cloned()
            .ok_or(UpstreamError::Unavailable)?;
        let definition = binding
            .tools
            .iter()
            .find(|t| t.name == tool)
            .map(|t| t.definition.clone())
            .ok_or(UpstreamError::Protocol)?;
        let called = crate::upstream::with_client!(self, &conn, |client| {
            let era = client.detect(conn.era.map(Into::into)).await?;
            self.remember_era(&conn, era).await;
            client
                .call_tool(
                    Some(era),
                    ToolCall {
                        name: tool,
                        definition: &definition,
                        arguments,
                        retry_safe: false,
                    },
                )
                .await
        })?;
        Ok(called.result)
    }
}
