//! Single-use authorization codes in D1 (design: one conditional UPDATE that
//! must change exactly one row).

use serde_json::json;
use worker::*;

use crate::j;

pub async fn handle(req: Request, env: Env, path: &str) -> Result<Response> {
    let db = env.d1("DB")?;
    let url = req.url()?;
    let get = |k: &str| url.query_pairs().find(|(a, _)| a == k).map(|(_, v)| v.to_string());
    match path {
        "/d1/init" => {
            db.exec("CREATE TABLE IF NOT EXISTS codes (id TEXT PRIMARY KEY, status TEXT NOT NULL, created_at INTEGER)").await?;
            db.exec("DELETE FROM codes").await?;
            db.prepare("INSERT INTO codes (id, status, created_at) VALUES (?, 'pending', ?)")
                .bind(&["code-1".into(), (Date::now().as_millis() as f64).into()])?
                .run()
                .await?;
            j(json!({"ok": true}), 200)
        }
        "/d1/redeem" => {
            let id = get("id").unwrap_or_else(|| "code-1".into());
            let started = Date::now().as_millis();
            let res = db
                .prepare("UPDATE codes SET status = 'used' WHERE id = ? AND status = 'pending'")
                .bind(&[id.into()])?
                .run()
                .await?;
            let changed = res.meta()?.and_then(|m| m.changes).unwrap_or(0);
            j(json!({"changed": changed, "ms": Date::now().as_millis() - started}), 200)
        }
        _ => j(json!({"error": "not_found"}), 404),
    }
}
