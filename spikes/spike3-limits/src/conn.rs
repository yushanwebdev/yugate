//! One upstream connection's token state (design: connection DO).
//!
//! Single-flight: concurrent calls with an expired access token share ONE
//! upstream refresh, via a `refreshing` row written before the upstream call
//! plus an in-memory shared future. A `refreshing` row with no in-memory
//! future means a previous run died mid-refresh: outcome unknown, so the
//! connection becomes `needs_reauth` and the old refresh token is never
//! retried.

use std::{cell::RefCell, panic::AssertUnwindSafe};

use futures::future::{FutureExt, LocalBoxFuture, Shared};
use serde_json::json;
use worker::*;

use crate::{j, upstream};

type Flight = Shared<LocalBoxFuture<'static, std::result::Result<(), String>>>;

#[durable_object]
pub struct Conn {
    state: State,
    env: Env,
    // With panic=unwind, Durable Object fields must be RefUnwindSafe; a panic
    // mid-call can leave this cell inconsistent, which recovery handles by
    // treating a stale `refreshing` row as needs_reauth.
    inflight: AssertUnwindSafe<RefCell<Option<Flight>>>,
}

impl DurableObject for Conn {
    fn new(state: State, env: Env) -> Self {
        let sql = state.storage().sql();
        let _ = sql.exec("CREATE TABLE IF NOT EXISTS conn (id INTEGER PRIMARY KEY, access TEXT, refresh TEXT, expires_at INTEGER, status TEXT)", None);
        let _ = sql.exec("CREATE TABLE IF NOT EXISTS refreshing (id INTEGER PRIMARY KEY, started_at INTEGER)", None);
        Self { state, env, inflight: AssertUnwindSafe(RefCell::new(None)) }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        let url = req.url()?;
        let get = |k: &str| url.query_pairs().find(|(a, _)| a == k).map(|(_, v)| v.to_string());
        let sql = self.state.storage().sql();
        match url.path() {
            "/conn/init" => {
                // Start with an expired access token and a valid refresh token.
                let refresh = get("refresh").unwrap_or_else(|| "r0".into());
                sql.exec("DELETE FROM conn", None)?;
                sql.exec("DELETE FROM refreshing", None)?;
                sql.exec(
                    "INSERT INTO conn (id, access, refresh, expires_at, status) VALUES (1, 'a-expired', ?, 0, 'active')",
                    vec![refresh.as_str().into()],
                )?;
                *self.inflight.borrow_mut() = None;
                j(json!({"ok": true}), 200)
            }
            "/conn/status" => {
                let rows: Vec<serde_json::Value> = sql.exec("SELECT status, refresh FROM conn WHERE id = 1", None)?.to_array()?;
                let pending: Vec<serde_json::Value> = sql.exec("SELECT started_at FROM refreshing", None)?.to_array()?;
                j(json!({"conn": rows, "refreshing_rows": pending.len()}), 200)
            }
            "/conn/call" => self.call(&sql, get("crash").as_deref() == Some("1")).await,
            _ => j(json!({"error": "not_found"}), 404),
        }
    }
}

impl Conn {
    async fn call(&self, sql: &SqlStorage, crash: bool) -> Result<Response> {
        // Stale `refreshing` row and nothing in flight: a prior run died.
        let pending: Vec<serde_json::Value> = sql.exec("SELECT started_at FROM refreshing", None)?.to_array()?;
        if !pending.is_empty() && self.inflight.borrow().is_none() {
            sql.exec("UPDATE conn SET status = 'needs_reauth' WHERE id = 1", None)?;
            sql.exec("DELETE FROM refreshing", None)?;
        }
        let row = |sql: &SqlStorage| -> Result<serde_json::Value> {
            let rows: Vec<serde_json::Value> = sql.exec("SELECT access, refresh, expires_at, status FROM conn WHERE id = 1", None)?.to_array()?;
            rows.into_iter().next().ok_or_else(|| Error::from("no connection"))
        };
        let mut r = row(sql)?;
        if r["status"] == "needs_reauth" {
            return j(json!({"error": "needs_reauth"}), 409);
        }
        if r["expires_at"].as_i64().unwrap_or(0) <= Date::now().as_millis() as i64 {
            let flight = {
                let mut slot = self.inflight.borrow_mut();
                match slot.as_ref() {
                    Some(f) => f.clone(),
                    None => {
                        sql.exec("INSERT OR REPLACE INTO refreshing (id, started_at) VALUES (1, ?)", vec![(Date::now().as_millis() as i64).into()])?;
                        let f = do_refresh(sql.clone(), upstream(&self.env)?, r["refresh"].as_str().unwrap_or("").to_string(), crash)
                            .boxed_local()
                            .shared();
                        *slot = Some(f.clone());
                        f
                    }
                }
            };
            let outcome = flight.await;
            *self.inflight.borrow_mut() = None;
            if let Err(e) = outcome {
                return j(json!({"error": "refresh_failed", "detail": e}), 502);
            }
            r = row(sql)?;
        }
        let token = r["access"].as_str().unwrap_or("").to_string();
        let mut init = RequestInit::new();
        init.with_headers({
            let h = Headers::new();
            h.set("authorization", &format!("Bearer {token}"))?;
            h
        });
        let resp = Fetch::Request(Request::new_with_init(&format!("{}/tool", upstream(&self.env)?), &init)?).send().await?;
        j(json!({"upstream_status": resp.status_code()}), 200)
    }
}

async fn do_refresh(sql: SqlStorage, base: String, refresh: String, crash: bool) -> std::result::Result<(), String> {
    let mut init = RequestInit::new();
    init.with_method(Method::Post);
    init.with_body(Some(refresh.clone().into()));
    let req = Request::new_with_init(&format!("{base}/token"), &init).map_err(|e| e.to_string())?;
    let mut resp = Fetch::Request(req).send().await.map_err(|e| e.to_string())?;
    if resp.status_code() != 200 {
        // Outcome known: failed. Clear the marker, keep the old tokens.
        let _ = sql.exec("DELETE FROM refreshing", None);
        return Err(format!("upstream {}", resp.status_code()));
    }
    let v: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    if crash {
        // Simulated isolate death between the upstream refresh and the write.
        return Err("simulated crash before persisting".into());
    }
    let expires = Date::now().as_millis() as i64 + v["expires_in"].as_i64().unwrap_or(300) * 1000;
    sql.exec(
        "UPDATE conn SET access = ?, refresh = ?, expires_at = ? WHERE id = 1",
        vec![v["access_token"].as_str().unwrap_or("").into(), v["refresh_token"].as_str().unwrap_or("").into(), expires.into()],
    )
    .map_err(|e| e.to_string())?;
    sql.exec("DELETE FROM refreshing", None).map_err(|e| e.to_string())?;
    Ok(())
}
