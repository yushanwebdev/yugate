//! D1-backed [`CasStore`]. Compare-and-swap is one statement whose changed-row
//! count decides the outcome (the Spike 3 pattern), so two writers can never
//! both win.

use worker::{D1Database, Error, wasm_bindgen::JsValue};
use yugate_core::store::{CasOutcome, CasStore, Versioned};

pub struct D1Kv {
    pub db: D1Database,
}

fn text(v: Vec<u8>) -> Result<String, Error> {
    String::from_utf8(v).map_err(|_| Error::RustError("non-utf8 value".into()))
}

fn int(v: u64) -> JsValue {
    // Versions stay far below 2^53.
    JsValue::from_f64(v as f64)
}

impl CasStore for D1Kv {
    type Error = Error;

    async fn get(&self, key: &str) -> Result<Option<Versioned>, Error> {
        let row = self
            .db
            .prepare("SELECT version, value FROM kv WHERE key = ?")
            .bind(&[key.into()])?
            .first::<serde_json::Value>(None)
            .await?;
        Ok(row.map(|r| Versioned {
            version: r["version"].as_u64().unwrap_or(0),
            value: r["value"].as_str().unwrap_or_default().as_bytes().to_vec(),
        }))
    }

    async fn compare_and_swap(
        &self,
        key: &str,
        expected: Option<u64>,
        value: Vec<u8>,
    ) -> Result<CasOutcome, Error> {
        let value = text(value)?;
        let (stmt, binds, next) = match expected {
            None => (
                "INSERT INTO kv (key, version, value) VALUES (?, 1, ?) ON CONFLICT (key) DO NOTHING",
                vec![key.into(), value.as_str().into()],
                1,
            ),
            Some(v) => (
                "UPDATE kv SET version = version + 1, value = ? WHERE key = ? AND version = ?",
                vec![value.as_str().into(), key.into(), int(v)],
                v + 1,
            ),
        };
        let res = self.db.prepare(stmt).bind(&binds)?.run().await?;
        let changed = res.meta()?.and_then(|m| m.changes).unwrap_or(0);
        Ok(if changed == 1 {
            CasOutcome::Written(next)
        } else {
            CasOutcome::Conflict
        })
    }
}
