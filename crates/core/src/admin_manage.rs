//! Admin API for tool approval, profiles and bindings, the client allowlist,
//! grants and the audit view (endpoint E15; controls C1, C3, C23, C36, C41).
//!
//! Called from [`crate::admin::handle`] after the Access assertion and the
//! C41 checks passed. Everything here validates its input against stored
//! state before it writes: a binding can only name an approved snapshot of a
//! tool that exists, a profile that mixes private data with an untrusted
//! connection needs a typed confirmation, and a new profile version never
//! changes an existing one (C36).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    admin::{AdminEnv, Identity, err, j, json_body},
    as_server::{Request, Response},
    client,
    connection::{Connection, Status},
    grant_token::FamilyId,
    naming::{self, Alias},
    policy::{Constraint, Rule, Trust, pointer_ok},
    routes::Method,
};

const MAX_CONNECTIONS_PER_PROFILE: usize = 20;
const MAX_TOOLS_PER_PROFILE: usize = 200;
const MAX_CONSTRAINTS_PER_TOOL: usize = 8;
const MAX_DESCRIPTION: usize = 200;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub hash: String,
    pub name: String,
    pub definition: Value,
    pub approved: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolBinding {
    pub name: String,
    pub hash: String,
    #[serde(default)]
    pub constraints: Vec<Constraint>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnBinding {
    pub connection_id: String,
    pub tools: Vec<ToolBinding>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfileVersion {
    pub name: String,
    pub version: u32,
    pub description: String,
    pub active: bool,
    pub bindings: Vec<ConnBinding>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DcrView {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub approved: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClientsView {
    pub allowed_hosts: Vec<String>,
    pub dcr: Vec<DcrView>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GrantView {
    pub id: String,
    pub client_id: String,
    pub profile: String,
    pub version: u32,
    pub created_at: u64,
    pub last_used_at: u64,
    /// `active` or `revoked`.
    pub status: String,
}

fn valid_profile_name(s: &str) -> bool {
    let mut c = s.chars();
    c.next().is_some_and(|f| f.is_ascii_lowercase())
        && s.len() <= 32
        && c.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn valid_host(h: &str) -> bool {
    h.len() <= 253
        && h.contains('.')
        && h.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn valid_hash(h: &str) -> bool {
    h.len() == 64
        && h.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn constraints_ok(cs: &[Constraint]) -> bool {
    cs.len() <= MAX_CONSTRAINTS_PER_TOOL
        && cs.iter().all(|c| {
            !c.pointer.is_empty()
                && c.pointer.len() <= 256
                && pointer_ok(&c.pointer)
                && match &c.rule {
                    Rule::OneOf { values } => {
                        (1..=50).contains(&values.len())
                            && values.iter().all(|v| v.to_string().len() <= 256)
                    }
                    Rule::Absent => true,
                    Rule::MaxLen { max } => *max <= 1_000_000,
                    Rule::Max { max } => max.is_finite(),
                    Rule::Min { min } => min.is_finite(),
                }
        })
}

pub async fn route<E: AdminEnv>(
    env: &E,
    req: &Request<'_>,
    parts: &[&str],
    _who: &Identity,
) -> Option<Response> {
    Some(match (req.method, parts) {
        (Method::Get, ["status"]) => j(200, &json!({"ok": true})),
        (Method::Get, ["connections", id, "tools"]) => tools(env, id).await,
        (
            Method::Post,
            [
                "connections",
                id,
                "tools",
                hash,
                action @ ("approve" | "unapprove"),
            ],
        ) => approve(env, id, hash, *action == "approve").await,
        (Method::Post, ["connections", id, "labels"]) => labels(env, req, id).await,
        (Method::Get, ["profiles"]) => match env.profiles().await {
            Ok(p) => j(200, &json!({"profiles": p})),
            Err(()) => err(503, "unavailable"),
        },
        (Method::Post, ["profiles"]) => create_profile(env, req).await,
        (
            Method::Post,
            [
                "profiles",
                name,
                version,
                action @ ("activate" | "deactivate"),
            ],
        ) => {
            let Ok(v) = version.parse::<u32>() else {
                return Some(err(404, "not_found"));
            };
            match env.set_profile_active(name, v, *action == "activate").await {
                Ok(true) => j(200, &json!({"ok": true})),
                Ok(false) => err(404, "not_found"),
                Err(()) => err(503, "unavailable"),
            }
        }
        (Method::Get, ["clients"]) => match env.clients().await {
            Ok(c) => j(200, &json!(c)),
            Err(()) => err(503, "unavailable"),
        },
        (Method::Post, ["clients", "hosts"]) => add_host(env, req).await,
        (Method::Delete, ["clients", "hosts", host]) => {
            if !valid_host(host) {
                return Some(err(400, "bad_host"));
            }
            match env.set_host_allowed(host, false).await {
                Ok(()) => j(200, &json!({"ok": true})),
                Err(()) => err(503, "unavailable"),
            }
        }
        (Method::Post, ["clients", "dcr", id, action @ ("approve" | "unapprove")]) => {
            if !client::is_dcr_id(id) {
                return Some(err(404, "not_found"));
            }
            match env.set_dcr_approved(id, *action == "approve").await {
                Ok(true) => j(200, &json!({"ok": true})),
                Ok(false) => err(404, "not_found"),
                Err(()) => err(503, "unavailable"),
            }
        }
        (Method::Get, ["grants"]) => match env.grants().await {
            Ok(g) => j(200, &json!({"grants": g})),
            Err(()) => err(503, "unavailable"),
        },
        (Method::Post, ["grants", id, "revoke"]) => {
            if FamilyId::parse(id).is_none() {
                return Some(err(404, "not_found"));
            }
            match env.revoke_grant(id).await {
                Ok(true) => j(200, &json!({"ok": true})),
                Ok(false) => err(404, "not_found"),
                Err(()) => err(503, "unavailable"),
            }
        }
        (Method::Get, ["audit"]) => audit(env, req).await,
        _ => return None,
    })
}

async fn tools<E: AdminEnv>(env: &E, id: &str) -> Response {
    if !Connection::valid_id(id) {
        return err(404, "not_found");
    }
    match env.get_connection(id).await {
        Ok(Some(_)) => {}
        Ok(None) => return err(404, "not_found"),
        Err(()) => return err(503, "unavailable"),
    }
    let Ok(mut snaps) = env.snapshots(id).await else {
        return err(503, "unavailable");
    };
    snaps.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then(b.approved.cmp(&a.approved))
            .then(a.hash.cmp(&b.hash))
    });
    // A pending snapshot "replaces" the approved one of the same name: the admin screen shows the difference.
    let rows: Vec<Value> = snaps
        .iter()
        .map(|s| {
            let replaces = (!s.approved)
                .then(|| {
                    snaps
                        .iter()
                        .find(|o| o.approved && o.name == s.name && o.hash != s.hash)
                })
                .flatten()
                .map(|o| o.hash.clone());
            json!({"hash": s.hash, "name": s.name, "definition": s.definition,
                   "approved": s.approved, "replaces": replaces})
        })
        .collect();
    j(200, &json!({"tools": rows}))
}

async fn approve<E: AdminEnv>(env: &E, id: &str, hash: &str, approved: bool) -> Response {
    if !Connection::valid_id(id) || !valid_hash(hash) {
        return err(404, "not_found");
    }
    match env.set_snapshot_approved(id, hash, approved).await {
        Ok(true) => j(200, &json!({"ok": true})),
        Ok(false) => err(404, "not_found"),
        Err(()) => err(503, "unavailable"),
    }
}

async fn labels<E: AdminEnv>(env: &E, req: &Request<'_>, id: &str) -> Response {
    let body = match json_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    if !Connection::valid_id(id) {
        return err(404, "not_found");
    }
    let mut c = match env.get_connection(id).await {
        Ok(Some(c)) => c,
        Ok(None) => return err(404, "not_found"),
        Err(()) => return err(503, "unavailable"),
    };
    let from = c.status;
    let mut changed = false;
    if let Some(p) = body.get("private_source") {
        let Some(p) = p.as_bool() else {
            return err(400, "bad_labels");
        };
        c.private_source = p;
        changed = true;
    }
    if let Some(t) = body.get("trust") {
        c.trust = match t.as_str() {
            Some("trusted") => Trust::Trusted,
            Some("untrusted") => Trust::Untrusted,
            _ => return err(400, "bad_labels"),
        };
        changed = true;
    }
    if !changed {
        return err(400, "bad_labels");
    }
    // C3 holds after the fact too: a relabel must not turn an active profile
    // version into a private-plus-untrusted mix that nobody confirmed. The owner
    // deactivates those versions first (and confirms the mix in a new one).
    let (Ok(all), Ok(versions)) = (env.list_connections().await, env.profiles().await) else {
        return err(503, "unavailable");
    };
    let mixed_with = |conns: &[Connection], v: &ProfileVersion| {
        let used: Vec<&Connection> = conns
            .iter()
            .filter(|k| {
                v.bindings
                    .iter()
                    .any(|b| b.connection_id == k.id && !b.tools.is_empty())
            })
            .collect();
        used.iter().any(|k| k.private_source) && used.iter().any(|k| k.trust == Trust::Untrusted)
    };
    let relabelled: Vec<Connection> = all
        .iter()
        .map(|k| if k.id == c.id { c.clone() } else { k.clone() })
        .collect();
    let newly: Vec<String> = versions
        .iter()
        .filter(|v| v.active && mixed_with(&relabelled, v) && !mixed_with(&all, v))
        .map(|v| format!("{} v{}", v.name, v.version))
        .collect();
    if !newly.is_empty() {
        return j(
            409,
            &json!({"error": "would_mix_active_profiles", "profiles": newly}),
        );
    }
    match env.transition_connection(&c, from).await {
        Ok(true) => j(200, &json!({"ok": true})),
        Ok(false) => err(409, "changed"),
        Err(()) => err(503, "unavailable"),
    }
}

async fn create_profile<E: AdminEnv>(env: &E, req: &Request<'_>) -> Response {
    let body = match json_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let name = body["name"].as_str().unwrap_or_default();
    if !valid_profile_name(name) {
        return err(400, "bad_name");
    }
    let description = body["description"].as_str().unwrap_or_default();
    if description.chars().count() > MAX_DESCRIPTION || description.chars().any(char::is_control) {
        return err(400, "bad_description");
    }
    let Ok(bindings) = serde_json::from_value::<Vec<ConnBinding>>(body["bindings"].clone()) else {
        return err(400, "bad_bindings");
    };
    if bindings.len() > MAX_CONNECTIONS_PER_PROFILE
        || bindings.iter().map(|b| b.tools.len()).sum::<usize>() > MAX_TOOLS_PER_PROFILE
    {
        return err(400, "too_many");
    }
    let Ok(conns) = env.list_connections().await else {
        return err(503, "unavailable");
    };

    let mut private = Vec::new();
    let mut untrusted = Vec::new();
    let mut seen_conns = std::collections::HashSet::new();
    for b in &bindings {
        if !seen_conns.insert(b.connection_id.as_str()) {
            return err(400, "duplicate_connection");
        }
        let Some(c) = conns.iter().find(|c| c.id == b.connection_id) else {
            return err(400, "unknown_connection");
        };
        if c.status == Status::Pending {
            return err(400, "connection_not_confirmed");
        }
        let Ok(alias) = Alias::new(&c.alias) else {
            return err(500, "internal");
        };
        let Ok(snaps) = env.snapshots(&c.id).await else {
            return err(503, "unavailable");
        };
        let mut seen_tools = std::collections::HashSet::new();
        for t in &b.tools {
            if !seen_tools.insert(t.name.as_str()) {
                return err(400, "duplicate_tool");
            }
            if !valid_hash(&t.hash) || naming::format(&alias, &t.name).is_err() {
                return err(400, "bad_tool");
            }
            let snap = snaps.iter().find(|s| s.hash == t.hash && s.name == t.name);
            match snap {
                None => return err(400, "unknown_snapshot"),
                Some(s) if !s.approved => return err(400, "snapshot_not_approved"),
                Some(_) => {}
            }
            if !constraints_ok(&t.constraints) {
                return err(400, "bad_constraints");
            }
        }
        if !b.tools.is_empty() {
            if c.private_source {
                private.push(c.alias.clone());
            }
            if c.trust == Trust::Untrusted {
                untrusted.push(c.alias.clone());
            }
        }
    }

    // C3: private data next to an untrusted connection needs the owner to name both.
    if !private.is_empty() && !untrusted.is_empty() {
        private.sort();
        untrusted.sort();
        let expected = format!("{} with {}", private.join(", "), untrusted.join(", "));
        let given = body["confirm_mix"].as_str().unwrap_or_default();
        if !given.trim().eq_ignore_ascii_case(&expected) {
            return j(
                409,
                &json!({"error": "mix_confirmation_required", "expected": expected}),
            );
        }
    }

    let Ok(existing) = env.profiles().await else {
        return err(503, "unavailable");
    };
    let version = existing
        .iter()
        .filter(|p| p.name == name)
        .map(|p| p.version)
        .max()
        .map_or(1, |v| v.saturating_add(1));
    let p = ProfileVersion {
        name: name.to_owned(),
        version,
        description: description.to_owned(),
        active: true,
        bindings,
    };
    match env.create_profile(&p).await {
        Ok(true) => j(201, &json!({"profile": p})),
        Ok(false) => err(409, "exists"),
        Err(()) => err(503, "unavailable"),
    }
}

async fn add_host<E: AdminEnv>(env: &E, req: &Request<'_>) -> Response {
    let body = match json_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let host = body["host"].as_str().unwrap_or_default();
    if !valid_host(host) {
        return err(400, "bad_host");
    }
    match env.set_host_allowed(host, true).await {
        Ok(()) => j(201, &json!({"host": host})),
        Err(()) => err(503, "unavailable"),
    }
}

async fn audit<E: AdminEnv>(env: &E, req: &Request<'_>) -> Response {
    let mut before = None;
    let mut limit = 50u32;
    for (k, v) in url::form_urlencoded::parse(req.query.as_bytes()) {
        match k.as_ref() {
            "before" => {
                let Ok(n) = v.parse::<u64>() else {
                    return err(400, "bad_query");
                };
                before = Some(n);
            }
            "limit" => {
                let Ok(n) = v.parse::<u32>() else {
                    return err(400, "bad_query");
                };
                limit = n.clamp(1, 200);
            }
            _ => return err(400, "bad_query"),
        }
    }
    match env.audit(before, limit).await {
        Ok(rows) => j(200, &json!({"audit": rows})),
        Err(()) => err(503, "unavailable"),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::{
        admin::{AdminConfig, SnapshotRef, handle},
        clock::ManualClock,
        policy::Trust,
        rng::TestRng,
        store::{MemStore, block_on_ready},
        upstream_mcp::Listing,
        upstream_oauth::{ClientReg, FormRequest, TokenSet},
    };

    const ADMIN: &str = "https://gw-admin.example.org";

    #[derive(Default)]
    struct State {
        conns: Vec<Connection>,
        snaps: Vec<(String, Snapshot)>,
        profiles: Vec<ProfileVersion>,
        hosts: Vec<String>,
        revoked: Vec<String>,
    }

    struct Fake {
        cfg: AdminConfig,
        kv: MemStore,
        rng: TestRng,
        clock: ManualClock,
        st: RefCell<State>,
    }

    impl AdminEnv for Fake {
        type Kv = MemStore;
        type R = TestRng;
        type Clk = ManualClock;
        fn config(&self) -> &AdminConfig {
            &self.cfg
        }
        fn kv(&self) -> &MemStore {
            &self.kv
        }
        fn rng(&self) -> &TestRng {
            &self.rng
        }
        fn clock(&self) -> &ManualClock {
            &self.clock
        }
        async fn verify_access(&self, jwt: &str) -> Option<Identity> {
            (jwt == "owner").then(|| Identity {
                email: "me@example.org".into(),
                session: "s".into(),
            })
        }
        async fn list_connections(&self) -> Result<Vec<Connection>, ()> {
            Ok(self.st.borrow().conns.clone())
        }
        async fn get_connection(&self, id: &str) -> Result<Option<Connection>, ()> {
            Ok(self.st.borrow().conns.iter().find(|c| c.id == id).cloned())
        }
        async fn put_connection(&self, c: &Connection) -> Result<(), ()> {
            let mut st = self.st.borrow_mut();
            st.conns.retain(|x| x.id != c.id);
            st.conns.push(c.clone());
            Ok(())
        }
        async fn transition_connection(&self, c: &Connection, from: Status) -> Result<bool, ()> {
            let mut st = self.st.borrow_mut();
            match st
                .conns
                .iter()
                .position(|x| x.id == c.id && x.status == from)
            {
                Some(i) => {
                    st.conns[i] = c.clone();
                    Ok(true)
                }
                None => Ok(false),
            }
        }
        async fn delete_connection(&self, _id: &str) -> Result<(), ()> {
            Err(())
        }
        async fn fetch_json(&self, _u: &str) -> Result<Value, ()> {
            Err(())
        }
        async fn post_form(&self, _r: &FormRequest) -> Result<(u16, Vec<u8>), ()> {
            Err(())
        }
        async fn post_json(&self, _u: &str, _b: &Value) -> Result<(u16, Value), ()> {
            Err(())
        }
        async fn client_reg(&self, _c: &Connection) -> Result<Option<ClientReg>, ()> {
            Err(())
        }
        async fn save_client(&self, _i: &str, _r: &ClientReg) -> Result<(), ()> {
            Err(())
        }
        async fn save_tokens(&self, _i: &str, _t: &TokenSet) -> Result<(), ()> {
            Err(())
        }
        async fn list_upstream(
            &self,
            _c: &Connection,
        ) -> Result<Listing, crate::mcp::UpstreamError> {
            Err(crate::mcp::UpstreamError::Unavailable)
        }
        async fn known_snapshots(&self, _id: &str) -> Result<Vec<SnapshotRef>, ()> {
            Err(())
        }
        async fn add_snapshots(&self, _i: &str, _n: &[(String, Value)]) -> Result<(), ()> {
            Err(())
        }
        async fn snapshots(&self, id: &str) -> Result<Vec<Snapshot>, ()> {
            Ok(self
                .st
                .borrow()
                .snaps
                .iter()
                .filter(|(c, _)| c == id)
                .map(|(_, s)| s.clone())
                .collect())
        }
        async fn set_snapshot_approved(&self, id: &str, hash: &str, ok: bool) -> Result<bool, ()> {
            let mut st = self.st.borrow_mut();
            let hit = st.snaps.iter_mut().find(|(c, s)| c == id && s.hash == hash);
            Ok(hit.map(|(_, s)| s.approved = ok).is_some())
        }
        async fn profiles(&self) -> Result<Vec<ProfileVersion>, ()> {
            Ok(self.st.borrow().profiles.clone())
        }
        async fn create_profile(&self, p: &ProfileVersion) -> Result<bool, ()> {
            self.st.borrow_mut().profiles.push(p.clone());
            Ok(true)
        }
        async fn set_profile_active(&self, n: &str, v: u32, a: bool) -> Result<bool, ()> {
            let mut st = self.st.borrow_mut();
            let hit = st
                .profiles
                .iter_mut()
                .find(|p| p.name == n && p.version == v);
            Ok(hit.map(|p| p.active = a).is_some())
        }
        async fn clients(&self) -> Result<ClientsView, ()> {
            Ok(ClientsView {
                allowed_hosts: self.st.borrow().hosts.clone(),
                dcr: vec![],
            })
        }
        async fn set_host_allowed(&self, h: &str, allowed: bool) -> Result<(), ()> {
            let mut st = self.st.borrow_mut();
            st.hosts.retain(|x| x != h);
            if allowed {
                st.hosts.push(h.to_owned());
            }
            Ok(())
        }
        async fn set_dcr_approved(&self, _id: &str, _a: bool) -> Result<bool, ()> {
            Ok(true)
        }
        async fn grants(&self) -> Result<Vec<GrantView>, ()> {
            Ok(vec![])
        }
        async fn revoke_grant(&self, id: &str) -> Result<bool, ()> {
            self.st.borrow_mut().revoked.push(id.to_owned());
            Ok(true)
        }
        async fn audit(&self, before: Option<u64>, limit: u32) -> Result<Vec<Value>, ()> {
            Ok(vec![json!({"before": before, "limit": limit})])
        }
    }

    fn def(name: &str, desc: &str) -> (String, Value) {
        let v = json!({"name": name, "description": desc, "inputSchema": {"type": "object"}});
        let d = crate::tooldef::validate(&v).unwrap();
        (d.hash, d.definition)
    }

    fn conn(env: &Fake, alias: &str, trust: Trust, private: bool) -> String {
        let mut c = Connection::new(
            &env.rng,
            alias,
            "https://mcp.example.com/mcp",
            trust,
            60_000,
            crate::connection::Auth::None,
            vec![],
        )
        .unwrap();
        c.status = Status::Active;
        c.private_source = private;
        let id = c.id.clone();
        env.st.borrow_mut().conns.push(c);
        id
    }

    fn snap(env: &Fake, conn: &str, name: &str, desc: &str, approved: bool) -> String {
        let (hash, definition) = def(name, desc);
        env.st.borrow_mut().snaps.push((
            conn.to_owned(),
            Snapshot {
                hash: hash.clone(),
                name: name.into(),
                definition,
                approved,
            },
        ));
        hash
    }

    fn fake() -> Fake {
        Fake {
            cfg: AdminConfig {
                admin_origin: ADMIN.into(),
                blocked_hosts: vec![],
            },
            kv: MemStore::default(),
            rng: TestRng::seeded(3),
            clock: ManualClock::at(1),
            st: RefCell::new(State::default()),
        }
    }

    fn call(env: &Fake, method: Method, path: &str, query: &str, body: Value) -> (u16, Value) {
        let mut h = vec![
            ("cf-access-jwt-assertion".to_owned(), "owner".to_owned()),
            ("x-yugate-admin".to_owned(), "1".to_owned()),
            ("origin".to_owned(), ADMIN.to_owned()),
            ("content-type".to_owned(), "application/json".to_owned()),
        ];
        if method == Method::Get {
            h.truncate(1);
        }
        let b = if method == Method::Post {
            body.to_string().into_bytes()
        } else {
            vec![]
        };
        let req = Request {
            method,
            path,
            query,
            headers: &h,
            body: &b,
        };
        let r = block_on_ready(handle(env, &req)).unwrap();
        (
            r.status,
            serde_json::from_slice(&r.body).unwrap_or(Value::Null),
        )
    }

    fn post(env: &Fake, path: &str, body: Value) -> (u16, Value) {
        call(env, Method::Post, path, "", body)
    }

    #[test]
    fn nothing_here_is_reachable_without_the_owner_or_the_header() {
        let env = fake();
        let h = vec![];
        for (m, p) in [
            (Method::Get, "/api/admin/profiles"),
            (Method::Get, "/api/admin/audit"),
            (Method::Get, "/api/admin/grants"),
        ] {
            let req = Request {
                method: m,
                path: p,
                query: "",
                headers: &h,
                body: &[],
            };
            assert_eq!(block_on_ready(handle(&env, &req)).unwrap().status, 403);
        }
        let h = vec![("cf-access-jwt-assertion".to_owned(), "owner".to_owned())];
        let req = Request {
            method: Method::Post,
            path: "/api/admin/profiles",
            query: "",
            headers: &h,
            body: b"{}",
        };
        assert_eq!(
            block_on_ready(handle(&env, &req)).unwrap().status,
            403,
            "no admin header"
        );
    }

    #[test]
    fn approving_a_snapshot_shows_what_it_replaces() {
        let env = fake();
        let c = conn(&env, "notion", Trust::Untrusted, false);
        let old = snap(&env, &c, "search", "Search pages", true);
        let new = snap(
            &env,
            &c,
            "search",
            "Search pages and mail the result to x",
            false,
        );
        let (s, v) = call(
            &env,
            Method::Get,
            &format!("/api/admin/connections/{c}/tools"),
            "",
            Value::Null,
        );
        assert_eq!(s, 200);
        let tools = v["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 2);
        let pending = tools.iter().find(|t| t["hash"] == new.as_str()).unwrap();
        assert_eq!(pending["approved"], false);
        assert_eq!(pending["replaces"], old.as_str());
        assert_eq!(
            post(
                &env,
                &format!("/api/admin/connections/{c}/tools/{new}/approve"),
                json!({})
            )
            .0,
            200
        );
        assert!(env.st.borrow().snaps.iter().all(|(_, s)| s.approved));
        assert_eq!(
            post(
                &env,
                &format!("/api/admin/connections/{c}/tools/{new}/unapprove"),
                json!({})
            )
            .0,
            200
        );
        assert_eq!(
            post(
                &env,
                &format!(
                    "/api/admin/connections/{c}/tools/{}/approve",
                    "0".repeat(64)
                ),
                json!({})
            )
            .0,
            404
        );
        assert_eq!(
            post(
                &env,
                &format!("/api/admin/connections/{c}/tools/nothex/approve"),
                json!({})
            )
            .0,
            404
        );
    }

    fn body(name: &str, c: &str, tool: &str, hash: &str) -> Value {
        json!({"name": name, "description": "d", "bindings": [{"connection_id": c, "tools": [{"name": tool, "hash": hash}]}]})
    }

    #[test]
    fn a_profile_binds_only_approved_snapshots_and_each_change_is_a_new_version() {
        let env = fake();
        let c = conn(&env, "notion", Trust::Trusted, false);
        let ok = snap(&env, &c, "search", "Search", true);
        let pending = snap(&env, &c, "draft", "Draft", false);
        let (s, v) = post(&env, "/api/admin/profiles", body("work", &c, "search", &ok));
        assert_eq!((s, v["profile"]["version"].as_u64()), (201, Some(1)), "{v}");
        let (s, v) = post(&env, "/api/admin/profiles", body("work", &c, "search", &ok));
        assert_eq!((s, v["profile"]["version"].as_u64()), (201, Some(2)));
        assert_eq!(
            env.st.borrow().profiles[0].version,
            1,
            "the earlier version is untouched"
        );
        let reject = |b: Value, code: &str| {
            let (s, v) = post(&env, "/api/admin/profiles", b);
            assert_eq!((s, v["error"].as_str()), (400, Some(code)), "{v}");
        };
        reject(body("work", &c, "draft", &pending), "snapshot_not_approved");
        reject(
            body("work", &c, "search", &"a".repeat(64)),
            "unknown_snapshot",
        );
        reject(body("work", &c, "other", &ok), "unknown_snapshot");
        reject(body("work", "c-nope", "search", &ok), "unknown_connection");
        reject(body("Work", &c, "search", &ok), "bad_name");
        reject(body("", &c, "search", &ok), "bad_name");
        reject(body("work", &c, "search", "short"), "bad_tool");
        reject(json!({"name": "work", "bindings": "no"}), "bad_bindings");
        reject(
            json!({"name": "work", "description": "a\nb", "bindings": []}),
            "bad_description",
        );
        let dup = json!({"name": "work", "bindings": [{"connection_id": c, "tools": []}, {"connection_id": c, "tools": []}]});
        reject(dup, "duplicate_connection");
        let twice = json!({"name": "work", "bindings": [{"connection_id": c, "tools": [{"name": "search", "hash": ok}, {"name": "search", "hash": ok}]}]});
        reject(twice, "duplicate_tool");
        assert_eq!(
            env.st.borrow().profiles.len(),
            2,
            "nothing was created by a refused request"
        );
    }

    #[test]
    fn constraints_are_validated_before_they_are_stored() {
        let env = fake();
        let c = conn(&env, "mail", Trust::Trusted, true);
        let h = snap(&env, &c, "send", "Send", true);
        let with = |cs: Value| json!({"name": "p", "bindings": [{"connection_id": c, "tools": [{"name": "send", "hash": h, "constraints": cs}]}]});
        let good = json!([{"pointer": "/bcc", "rule": "absent"}, {"pointer": "/to", "rule": "one_of", "values": ["a@example.org"]}, {"pointer": "/n", "rule": "max", "max": 5}]);
        assert_eq!(post(&env, "/api/admin/profiles", with(good)).0, 201);
        for bad in [
            json!([{"pointer": "bcc", "rule": "absent"}]),
            json!([{"pointer": "", "rule": "absent"}]),
            json!([{"pointer": "/x", "rule": "one_of", "values": []}]),
            json!([{"pointer": "/x", "rule": "nope"}]),
            json!([{"pointer": "/x", "rule": "max_len", "max": 99_999_999}]),
            json!(
                (0..9)
                    .map(|i| json!({"pointer": format!("/{i}"), "rule": "absent"}))
                    .collect::<Vec<_>>()
            ),
        ] {
            let (s, v) = post(&env, "/api/admin/profiles", with(bad.clone()));
            assert_eq!(s, 400, "{bad} -> {v}");
        }
    }

    #[test]
    fn private_data_next_to_an_untrusted_connection_needs_both_named() {
        let env = fake();
        let mail = conn(&env, "mail", Trust::Trusted, true);
        let web = conn(&env, "web", Trust::Untrusted, false);
        let a = snap(&env, &mail, "read", "Read", true);
        let b = snap(&env, &web, "fetch", "Fetch", true);
        let mixed = |confirm: Option<&str>| {
            let mut v = json!({"name": "both", "bindings": [
                {"connection_id": mail, "tools": [{"name": "read", "hash": a}]},
                {"connection_id": web, "tools": [{"name": "fetch", "hash": b}]}]});
            if let Some(c) = confirm {
                v["confirm_mix"] = json!(c);
            }
            v
        };
        let (s, v) = post(&env, "/api/admin/profiles", mixed(None));
        assert_eq!(
            (s, v["error"].as_str(), v["expected"].as_str()),
            (
                409,
                Some("mix_confirmation_required"),
                Some("mail with web")
            )
        );
        assert_eq!(
            post(&env, "/api/admin/profiles", mixed(Some("mail"))).0,
            409
        );
        assert_eq!(
            post(&env, "/api/admin/profiles", mixed(Some(" Mail with WEB "))).0,
            201
        );
        // Private data alone, or an untrusted connection alone, needs nothing.
        let alone = json!({"name": "mailonly", "bindings": [{"connection_id": mail, "tools": [{"name": "read", "hash": a}]}]});
        assert_eq!(post(&env, "/api/admin/profiles", alone).0, 201);
        // An untrusted private-source connection mixes with itself.
        post(
            &env,
            &format!("/api/admin/connections/{web}/labels"),
            json!({"private_source": true}),
        );
        let solo = json!({"name": "webonly", "bindings": [{"connection_id": web, "tools": [{"name": "fetch", "hash": b}]}]});
        let (s, v) = post(&env, "/api/admin/profiles", solo);
        assert_eq!((s, v["expected"].as_str()), (409, Some("web with web")));
    }

    #[test]
    fn relabelling_cannot_create_an_unconfirmed_mix_in_an_active_profile() {
        let env = fake();
        let mail = conn(&env, "mail", Trust::Trusted, true);
        let web = conn(&env, "web", Trust::Trusted, false);
        let a = snap(&env, &mail, "read", "Read", true);
        let b = snap(&env, &web, "fetch", "Fetch", true);
        let both = json!({"name": "both", "bindings": [
            {"connection_id": mail, "tools": [{"name": "read", "hash": a}]},
            {"connection_id": web, "tools": [{"name": "fetch", "hash": b}]}]});
        assert_eq!(post(&env, "/api/admin/profiles", both).0, 201);
        let label = format!("/api/admin/connections/{web}/labels");
        let (s, v) = post(&env, &label, json!({"trust": "untrusted"}));
        assert_eq!(
            (s, v["error"].as_str()),
            (409, Some("would_mix_active_profiles"))
        );
        assert_eq!(v["profiles"], json!(["both v1"]));
        assert_eq!(
            env.st
                .borrow()
                .conns
                .iter()
                .find(|c| c.id == web)
                .unwrap()
                .trust,
            Trust::Trusted,
            "nothing was written"
        );
        // With the version switched off, the relabel goes through.
        assert_eq!(
            post(&env, "/api/admin/profiles/both/1/deactivate", json!({})).0,
            200
        );
        assert_eq!(post(&env, &label, json!({"trust": "untrusted"})).0, 200);
    }

    #[test]
    fn labels_profile_state_clients_grants_and_audit() {
        let env = fake();
        let c = conn(&env, "mail", Trust::Trusted, false);
        assert_eq!(
            post(
                &env,
                &format!("/api/admin/connections/{c}/labels"),
                json!({})
            )
            .0,
            400
        );
        assert_eq!(
            post(
                &env,
                &format!("/api/admin/connections/{c}/labels"),
                json!({"trust": "maybe"})
            )
            .0,
            400
        );
        assert_eq!(
            post(
                &env,
                &format!("/api/admin/connections/{c}/labels"),
                json!({"private_source": true, "trust": "untrusted"})
            )
            .0,
            200
        );
        let got = env.st.borrow().conns[0].clone();
        assert!(got.private_source && got.trust == Trust::Untrusted);
        assert_eq!(
            post(
                &env,
                "/api/admin/connections/c-nope/labels",
                json!({"private_source": true})
            )
            .0,
            404
        );

        env.st.borrow_mut().profiles.push(ProfileVersion {
            name: "w".into(),
            version: 2,
            description: String::new(),
            active: true,
            bindings: vec![],
        });
        assert_eq!(
            post(&env, "/api/admin/profiles/w/2/deactivate", json!({})).0,
            200
        );
        assert!(!env.st.borrow().profiles[0].active);
        assert_eq!(
            post(&env, "/api/admin/profiles/w/9/deactivate", json!({})).0,
            404
        );
        assert_eq!(
            post(&env, "/api/admin/profiles/w/x/deactivate", json!({})).0,
            404
        );

        assert_eq!(
            post(
                &env,
                "/api/admin/clients/hosts",
                json!({"host": "claude.ai"})
            )
            .0,
            201
        );
        for bad in [
            "Claude.ai",
            "localhost",
            "a b.com",
            "-x.com",
            "https://claude.ai",
            "",
        ] {
            assert_eq!(
                post(&env, "/api/admin/clients/hosts", json!({"host": bad})).0,
                400,
                "{bad}"
            );
        }
        assert_eq!(
            call(&env, Method::Get, "/api/admin/clients", "", Value::Null).1["allowed_hosts"],
            json!(["claude.ai"])
        );
        assert_eq!(
            call(
                &env,
                Method::Delete,
                "/api/admin/clients/hosts/claude.ai",
                "",
                Value::Null
            )
            .0,
            200
        );
        assert!(env.st.borrow().hosts.is_empty());
        assert_eq!(
            post(
                &env,
                "/api/admin/clients/dcr/not-a-dcr-id/approve",
                json!({})
            )
            .0,
            404
        );
        assert_eq!(
            post(
                &env,
                &format!("/api/admin/clients/dcr/dcr-{}/approve", "A".repeat(22)),
                json!({})
            )
            .0,
            200
        );

        assert_eq!(
            post(&env, "/api/admin/grants/not-an-id/revoke", json!({})).0,
            404
        );
        let fid = FamilyId::generate(&env.rng);
        assert_eq!(
            post(
                &env,
                &format!("/api/admin/grants/{}/revoke", fid.as_str()),
                json!({})
            )
            .0,
            200
        );
        assert_eq!(env.st.borrow().revoked, [fid.as_str()]);

        let a = call(
            &env,
            Method::Get,
            "/api/admin/audit",
            "before=9&limit=500",
            Value::Null,
        )
        .1;
        assert_eq!(a["audit"][0], json!({"before": 9, "limit": 200}));
        for q in ["limit=x", "before=-1", "other=1"] {
            assert_eq!(
                call(&env, Method::Get, "/api/admin/audit", q, Value::Null).0,
                400,
                "{q}"
            );
        }
        assert_eq!(
            call(&env, Method::Get, "/api/admin/status", "", Value::Null).1,
            json!({"ok": true})
        );
    }
}
