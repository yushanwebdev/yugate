//! A refresh-token family in one Durable Object (design: "Where state lives").
//! Every transition is synchronous SQL with no await between the read and the
//! write, so the object's input gate makes it atomic. Variant `window=1`
//! implements deviation D1 (one-step window).

use serde_json::json;
use worker::*;

use crate::j;

#[durable_object]
pub struct Grant {
    state: State,
}

fn q(sql: &SqlStorage, query: &str, b: Vec<SqlStorageValue>) -> Result<Vec<serde_json::Value>> {
    sql.exec(query, b)?.to_array()
}

impl DurableObject for Grant {
    fn new(state: State, _env: Env) -> Self {
        let sql = state.storage().sql();
        let _ = sql.exec(
            "CREATE TABLE IF NOT EXISTS tokens (id TEXT PRIMARY KEY, seq INTEGER, superseded INTEGER DEFAULT 0, presented INTEGER DEFAULT 0, window_used INTEGER DEFAULT 0)",
            None,
        );
        let _ = sql.exec("CREATE TABLE IF NOT EXISTS fam (k TEXT PRIMARY KEY, v INTEGER)", None);
        Self { state }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        let url = req.url()?;
        let get = |k: &str| url.query_pairs().find(|(a, _)| a == k).map(|(_, v)| v.to_string());
        let sql = self.state.storage().sql();
        match url.path() {
            "/grant/init" => {
                let _ = sql.exec("DELETE FROM tokens", None)?;
                let _ = sql.exec("DELETE FROM fam", None)?;
                sql.exec("INSERT INTO tokens (id, seq) VALUES ('t1', 1)", None)?;
                j(json!({"token": "t1"}), 200)
            }
            "/grant/refresh" => {
                let presented = get("token").unwrap_or_default();
                let window = get("window").as_deref() == Some("1");
                refresh(&sql, &presented, window)
            }
            "/grant/live" => {
                let rows = q(&sql, "SELECT id FROM tokens WHERE superseded = 0", vec![])?;
                let revoked = q(&sql, "SELECT v FROM fam WHERE k = 'revoked'", vec![])?;
                j(json!({"live": rows, "revoked": !revoked.is_empty()}), 200)
            }
            _ => j(json!({"error": "not_found"}), 404),
        }
    }
}

fn refresh(sql: &SqlStorage, presented: &str, window: bool) -> Result<Response> {
    if !q(sql, "SELECT v FROM fam WHERE k = 'revoked'", vec![])?.is_empty() {
        return j(json!({"error": "invalid_grant", "why": "revoked"}), 400);
    }
    let rows = q(sql, "SELECT seq, superseded, window_used FROM tokens WHERE id = ?", vec![presented.into()])?;
    let Some(row) = rows.first() else {
        return j(json!({"error": "invalid_grant", "why": "unknown"}), 400);
    };
    let seq = row["seq"].as_i64().unwrap_or(0);
    let superseded = row["superseded"].as_i64().unwrap_or(0) != 0;
    let window_used = row["window_used"].as_i64().unwrap_or(0) != 0;
    let max = q(sql, "SELECT MAX(seq) AS m FROM tokens", vec![])?[0]["m"].as_i64().unwrap_or(0);

    if !superseded {
        sql.exec("UPDATE tokens SET superseded = 1, presented = 1 WHERE id = ?", vec![presented.into()])?;
        let next = format!("t{}", max + 1);
        sql.exec("INSERT INTO tokens (id, seq) VALUES (?, ?)", vec![next.as_str().into(), (max + 1).into()])?;
        return j(json!({"token": next, "how": "rotated"}), 200);
    }
    // D1: previous token, successor never presented, window not already spent.
    if window && seq == max - 1 && !window_used {
        let succ = q(sql, "SELECT id, presented FROM tokens WHERE seq = ?", vec![(seq + 1).into()])?;
        if succ.first().is_some_and(|s| s["presented"].as_i64() == Some(0)) {
            let sid = succ[0]["id"].as_str().unwrap_or_default().to_string();
            sql.exec("UPDATE tokens SET window_used = 1 WHERE id = ?", vec![presented.into()])?;
            sql.exec("UPDATE tokens SET superseded = 1, window_used = 1 WHERE id = ?", vec![sid.as_str().into()])?;
            let next = format!("t{}", max + 1);
            sql.exec("INSERT INTO tokens (id, seq) VALUES (?, ?)", vec![next.as_str().into(), (max + 1).into()])?;
            return j(json!({"token": next, "how": "window"}), 200);
        }
    }
    sql.exec("INSERT OR REPLACE INTO fam (k, v) VALUES ('revoked', 1)", None)?;
    j(json!({"error": "invalid_grant", "why": "replay"}), 400)
}
