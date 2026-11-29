//! The grant's Durable Object (design: "Where state lives"). It stores the
//! refresh-token family for one grant in its own SQLite and exposes the core's
//! compare-and-swap over a tiny JSON protocol. Reads and writes inside one
//! call have no `await` between them, so the object's input gate makes each
//! operation atomic; the core's CAS loop supplies the read-decide-write cycle.

use serde::{Deserialize, Serialize};
use worker::{
    DurableObject, Env, Error, Method, ObjectNamespace, Request, RequestInit, Response, Result,
    SqlStorage, SqlStorageValue, State, durable_object,
    wasm_bindgen::{self, JsValue},
};
use yugate_core::{
    grant_ops::GrantStores,
    grant_token::FamilyId,
    store::{CasOutcome, CasStore, Versioned},
};

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Op {
    Get {
        key: String,
    },
    Cas {
        key: String,
        expected: Option<u64>,
        value: String,
    },
    /// Remove everything (a deleted connection's credentials).
    Wipe,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Out {
    Wiped,
    Row { version: u64, value: String },
    Missing,
    Written { version: u64 },
    Conflict,
}

#[durable_object]
pub struct Grant {
    state: State,
}

fn rows(sql: &SqlStorage, q: &str, b: Vec<SqlStorageValue>) -> Result<Vec<serde_json::Value>> {
    sql.exec(q, b)?.to_array()
}

impl DurableObject for Grant {
    fn new(state: State, _env: Env) -> Self {
        let _ = state.storage().sql().exec(
            "CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, version INTEGER NOT NULL, value TEXT NOT NULL)",
            None,
        );
        Self { state }
    }

    async fn fetch(&self, mut req: Request) -> Result<Response> {
        let op: Op = req.json().await?;
        // No await below this line: the read and the write are one atomic step.
        let sql = self.state.storage().sql();
        let out = match op {
            Op::Get { key } => {
                let r = rows(
                    &sql,
                    "SELECT version, value FROM kv WHERE key = ?",
                    vec![key.into()],
                )?;
                match r.first() {
                    Some(r) => Out::Row {
                        version: r["version"].as_u64().unwrap_or(0),
                        value: r["value"].as_str().unwrap_or_default().to_owned(),
                    },
                    None => Out::Missing,
                }
            }
            Op::Wipe => {
                sql.exec("DELETE FROM kv", None)?;
                Out::Wiped
            }
            Op::Cas {
                key,
                expected,
                value,
            } => {
                let r = rows(
                    &sql,
                    "SELECT version FROM kv WHERE key = ?",
                    vec![key.as_str().into()],
                )?;
                let current = r.first().and_then(|r| r["version"].as_u64());
                if current != expected {
                    Out::Conflict
                } else {
                    let version = current.map_or(1, |v| v + 1);
                    sql.exec(
                        "INSERT INTO kv (key, version, value) VALUES (?, ?, ?) \
                         ON CONFLICT (key) DO UPDATE SET version = excluded.version, value = excluded.value",
                        vec![key.into(), (version as i64).into(), value.into()],
                    )?;
                    Out::Written { version }
                }
            }
        };
        Response::from_json(&out)
    }
}

/// One grant's store, reached through its Durable Object.
pub struct DoStore {
    ns: ObjectNamespace,
    name: String,
}

impl DoStore {
    async fn call(&self, op: &Op) -> Result<Out> {
        let stub = self.ns.id_from_name(&self.name)?.get_stub()?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_body(Some(JsValue::from_str(&serde_json::to_string(op)?)));
        let req = Request::new_with_init("https://grant.internal/", &init)?;
        let mut resp = stub.fetch_with_request(req).await?;
        if resp.status_code() != 200 {
            return Err(Error::RustError(format!(
                "grant object answered {}",
                resp.status_code()
            )));
        }
        resp.json().await
    }
}

impl CasStore for DoStore {
    type Error = Error;

    async fn get(&self, key: &str) -> Result<Option<Versioned>> {
        match self
            .call(&Op::Get {
                key: key.to_owned(),
            })
            .await?
        {
            Out::Row { version, value } => Ok(Some(Versioned {
                version,
                value: value.into_bytes(),
            })),
            _ => Ok(None),
        }
    }

    async fn compare_and_swap(
        &self,
        key: &str,
        expected: Option<u64>,
        value: Vec<u8>,
    ) -> Result<CasOutcome> {
        let value = String::from_utf8(value).map_err(|_| Error::RustError("non-utf8".into()))?;
        match self
            .call(&Op::Cas {
                key: key.to_owned(),
                expected,
                value,
            })
            .await?
        {
            Out::Written { version } => Ok(CasOutcome::Written(version)),
            _ => Ok(CasOutcome::Conflict),
        }
    }
}

impl DoStore {
    /// Delete every record in this object.
    pub async fn wipe(&self) -> Result<()> {
        self.call(&Op::Wipe).await.map(|_| ())
    }
}

pub struct DoGrants {
    pub ns: ObjectNamespace,
    pub db: worker::D1Database,
}

impl DoGrants {
    /// A connection's credential store: the same kind of object, named apart from grants.
    pub fn for_connection(&self, connection_id: &str) -> DoStore {
        DoStore {
            ns: self.ns.clone(),
            name: format!("conn:{connection_id}"),
        }
    }
}

impl GrantStores for DoGrants {
    type Store = DoStore;

    async fn created(&self, f: &yugate_core::family::Family) {
        // The index only feeds the admin grants screen, so a failure never blocks the
        // login, but it is retried and logged: an unindexed grant is revocable only by
        // its token, not from the screen.
        for _ in 0..3 {
            let q = self
                .db
                .prepare("INSERT OR IGNORE INTO grants (id, client_id, profile, version, created_at) VALUES (?, ?, ?, ?, ?)")
                .bind(&[
                    f.id.as_str().into(),
                    f.client_id.as_str().into(),
                    f.profile.as_str().into(),
                    JsValue::from_f64(f64::from(f.profile_version)),
                    JsValue::from_f64(f.created_at.0 as f64),
                ]);
            if let Ok(q) = q
                && q.run().await.is_ok()
            {
                return;
            }
        }
        worker::console_error!("grant index write failed for {}", f.id.as_str());
    }

    fn for_family(&self, id: &FamilyId) -> DoStore {
        DoStore {
            ns: self.ns.clone(),
            name: format!("grant:{}", id.as_str()),
        }
    }
    async fn profile_active(&self, profile: &str, version: u32) -> Result<bool, ()> {
        let row = self
            .db
            .prepare("SELECT 1 AS ok FROM profiles WHERE name = ? AND version = ? AND active = 1")
            .bind(&[profile.into(), JsValue::from_f64(f64::from(version))])
            .map_err(|_| ())?
            .first::<serde_json::Value>(None)
            .await
            .map_err(|_| ())?;
        Ok(row.is_some())
    }
}
