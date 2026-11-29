//! Upstream credentials at rest and in use (controls C30, C39; endpoint E14).
//!
//! Tokens and the registered client live in the connection's own store (a
//! Durable Object), sealed with the envelope format. The access token is
//! refreshed on demand by [`TokenManager`], with a lease in the same store so
//! that parallel requests make exactly one refresh: refresh tokens rotate at
//! some providers, and a second parallel refresh would burn the first one's
//! result.

use std::cell::RefCell;

use crate::{
    clock::Clock,
    envelope::{Aead, Sealer},
    rng::Rng,
    store::{CasOutcome, CasStore},
    upstream_mcp::{CredError, Credentials},
    upstream_oauth::{self, ClientReg, FormRequest, TokenError, TokenSet},
    upstream_pin::Pin,
};

const TOKENS: &str = "tokens";
const CLIENT: &str = "client";
const LEASE: &str = "lease";
const PURPOSE_TOKENS: &str = "upstream-tokens";
const PURPOSE_CLIENT: &str = "upstream-client";

/// An access token is refreshed this long before it expires.
const SKEW_SECS: u64 = 60;
/// How long one refresher may hold the lease.
const LEASE_MS: u64 = 30_000;
const WAIT_MS: u64 = 250;
const MAX_WAITS: usize = 24;

/// One connection's sealed credential records.
pub struct CredStore<'a, S: CasStore, A: Aead, R: Rng> {
    pub store: &'a S,
    pub sealer: Sealer<'a, A, R>,
    pub connection_id: &'a str,
}

impl<S: CasStore, A: Aead, R: Rng> CredStore<'_, S, A, R> {
    async fn read<T: serde::de::DeserializeOwned>(
        &self,
        key: &str,
        purpose: &str,
    ) -> Result<Option<(u64, T)>, CredError> {
        let Some(row) = self
            .store
            .get(key)
            .await
            .map_err(|_| CredError::Unavailable)?
        else {
            return Ok(None);
        };
        let text = String::from_utf8(row.value).map_err(|_| CredError::Unavailable)?;
        if text.is_empty() {
            return Ok(None);
        }
        let plain = self
            .sealer
            .open(key, self.connection_id, purpose, &text)
            .map_err(|_| CredError::Unavailable)?;
        let v = serde_json::from_slice(&plain).map_err(|_| CredError::Unavailable)?;
        Ok(Some((row.version, v)))
    }

    async fn write<T: serde::Serialize>(
        &self,
        key: &str,
        purpose: &str,
        expected: Option<u64>,
        v: &T,
    ) -> Result<CasOutcome, CredError> {
        let plain = serde_json::to_vec(v).map_err(|_| CredError::Unavailable)?;
        let sealed = self
            .sealer
            .seal(key, self.connection_id, purpose, &plain)
            .map_err(|_| CredError::Unavailable)?;
        self.store
            .compare_and_swap(key, expected, sealed.into_bytes())
            .await
            .map_err(|_| CredError::Unavailable)
    }

    pub async fn tokens(&self) -> Result<Option<(u64, TokenSet)>, CredError> {
        self.read(TOKENS, PURPOSE_TOKENS).await
    }

    /// Store a token set, whatever was there before (a new authorization).
    pub async fn put_tokens(&self, t: &TokenSet) -> Result<(), CredError> {
        for _ in 0..3 {
            let expected = self
                .store
                .get(TOKENS)
                .await
                .map_err(|_| CredError::Unavailable)?
                .map(|r| r.version);
            if matches!(
                self.write(TOKENS, PURPOSE_TOKENS, expected, t).await?,
                CasOutcome::Written(_)
            ) {
                return Ok(());
            }
        }
        Err(CredError::Unavailable)
    }

    /// The registered client. A record sealed under a retired key is re-sealed
    /// under the active one on the way (best effort, compare-and-swap), so using a
    /// connection after a key rotation (C30) is what migrates it. Tokens migrate
    /// the same way, at their next refresh.
    pub async fn client(&self) -> Result<Option<ClientReg>, CredError> {
        let Some((version, reg)) = self.read::<ClientReg>(CLIENT, PURPOSE_CLIENT).await? else {
            return Ok(None);
        };
        if let Ok(Some(row)) = self.store.get(CLIENT).await
            && row.version == version
            && std::str::from_utf8(&row.value)
                .is_ok_and(|t| crate::envelope::needs_rotation(t, self.sealer.active_key))
        {
            let _ = self
                .write(CLIENT, PURPOSE_CLIENT, Some(version), &reg)
                .await;
        }
        Ok(Some(reg))
    }

    /// Re-seal everything stored under a retired key so the old key can be dropped
    /// (C30). Returns whether anything is still sealed under another key afterwards.
    /// A record that cannot be opened at all (its key is gone) is an error, not a
    /// silent skip.
    pub async fn migrate(&self) -> Result<bool, CredError> {
        self.client().await?;
        if let Some((version, tokens)) = self.read::<TokenSet>(TOKENS, PURPOSE_TOKENS).await?
            && let Ok(Some(row)) = self.store.get(TOKENS).await
            && row.version == version
            && std::str::from_utf8(&row.value)
                .is_ok_and(|t| crate::envelope::needs_rotation(t, self.sealer.active_key))
        {
            let _ = self
                .write(TOKENS, PURPOSE_TOKENS, Some(version), &tokens)
                .await;
        }
        self.needs_rotation().await
    }

    /// Whether any stored record is sealed under a key other than the active one.
    pub async fn needs_rotation(&self) -> Result<bool, CredError> {
        for key in [TOKENS, CLIENT] {
            if let Some(row) = self
                .store
                .get(key)
                .await
                .map_err(|_| CredError::Unavailable)?
                && let Ok(t) = std::str::from_utf8(&row.value)
                && !t.is_empty()
                && crate::envelope::needs_rotation(t, self.sealer.active_key)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub async fn put_client(&self, c: &ClientReg) -> Result<(), CredError> {
        for _ in 0..3 {
            let expected = self
                .store
                .get(CLIENT)
                .await
                .map_err(|_| CredError::Unavailable)?
                .map(|r| r.version);
            if matches!(
                self.write(CLIENT, PURPOSE_CLIENT, expected, c).await?,
                CasOutcome::Written(_)
            ) {
                return Ok(());
            }
        }
        Err(CredError::Unavailable)
    }
}

/// What the manager needs from the adapter besides storage.
#[allow(async_fn_in_trait)]
pub trait Refresher {
    /// POST a form to the pinned token endpoint.
    async fn post_form(&self, req: &FormRequest) -> Result<(u16, Vec<u8>), ()>;
    async fn sleep_ms(&self, ms: u64);
    /// The refresh token was refused: record that the owner must authorize again.
    /// `client_rejected`: the registration itself was refused (`invalid_client`).
    async fn flag_reauth(&self, client_rejected: bool);
}

/// The upstream bearer for one request, refreshed single-flight.
pub struct TokenManager<'a, S: CasStore, A: Aead, R: Rng, C: Clock, F: Refresher> {
    pub creds: CredStore<'a, S, A, R>,
    /// `None` for a connection that needs no credential.
    pub pin: Option<&'a Pin>,
    pub clock: &'a C,
    pub refresher: &'a F,
    given: RefCell<Option<String>>,
}

impl<'a, S: CasStore, A: Aead, R: Rng, C: Clock, F: Refresher> TokenManager<'a, S, A, R, C, F> {
    pub fn new(
        creds: CredStore<'a, S, A, R>,
        pin: Option<&'a Pin>,
        clock: &'a C,
        refresher: &'a F,
    ) -> Self {
        Self {
            creds,
            pin,
            clock,
            refresher,
            given: RefCell::new(None),
        }
    }

    async fn release(&self, version: u64) {
        let _ = self
            .creds
            .store
            .compare_and_swap(LEASE, Some(version), b"0".to_vec())
            .await;
    }

    async fn refresh(
        &self,
        pin: &Pin,
        version: u64,
        old: &TokenSet,
    ) -> Result<TokenSet, CredError> {
        let Some(rt) = old.refresh_token.as_deref() else {
            return Err(CredError::NeedsReauth);
        };
        let Some(reg) = self.creds.client().await? else {
            return Err(CredError::NeedsReauth);
        };
        let request = upstream_oauth::refresh_request(pin, &reg, rt);
        let (_, body) = self
            .refresher
            .post_form(&request)
            .await
            .map_err(|()| CredError::Unavailable)?;
        match upstream_oauth::parse_token_response(&body, self.clock.now(), Some(rt)) {
            Ok(new) => {
                match self
                    .creds
                    .write(TOKENS, PURPOSE_TOKENS, Some(version), &new)
                    .await?
                {
                    CasOutcome::Written(_) => Ok(new),
                    // The lease makes this rare; the caller loops and reads the winner's tokens.
                    CasOutcome::Conflict => Err(CredError::Unavailable),
                }
            }
            Err(e @ (TokenError::InvalidGrant | TokenError::InvalidClient)) => {
                self.refresher
                    .flag_reauth(e == TokenError::InvalidClient)
                    .await;
                Err(CredError::NeedsReauth)
            }
            Err(_) => Err(CredError::Unavailable),
        }
    }
}

impl<S: CasStore, A: Aead, R: Rng, C: Clock, F: Refresher> Credentials
    for TokenManager<'_, S, A, R, C, F>
{
    async fn bearer(&self, force_refresh: bool) -> Result<Option<String>, CredError> {
        let Some(pin) = self.pin else {
            return Ok(None);
        };
        for _ in 0..MAX_WAITS {
            let Some((_, tokens)) = self.creds.tokens().await? else {
                return Err(CredError::NeedsReauth);
            };
            // After a 401 the token we handed out is suspect; a different one is already newer.
            let rejected = force_refresh
                && self.given.borrow().as_deref() == Some(tokens.access_token.as_str());
            if !rejected && !tokens.expires_within(self.clock.now(), SKEW_SECS) {
                *self.given.borrow_mut() = Some(tokens.access_token.clone());
                return Ok(Some(tokens.access_token));
            }

            // Take the refresh lease, or wait for whoever holds it.
            let now = self.clock.now().0;
            let lease = self
                .creds
                .store
                .get(LEASE)
                .await
                .map_err(|_| CredError::Unavailable)?;
            let held_until = lease
                .as_ref()
                .and_then(|l| std::str::from_utf8(&l.value).ok()?.parse::<u64>().ok())
                .unwrap_or(0);
            if held_until > now {
                self.refresher.sleep_ms(WAIT_MS).await;
                continue;
            }
            let taken = self
                .creds
                .store
                .compare_and_swap(
                    LEASE,
                    lease.map(|l| l.version),
                    (now + LEASE_MS).to_string().into_bytes(),
                )
                .await
                .map_err(|_| CredError::Unavailable)?;
            let CasOutcome::Written(lease_version) = taken else {
                continue;
            };

            // Someone may have refreshed between our read and the lease.
            let current = self.creds.tokens().await;
            let outcome = match current {
                Ok(Some((v, t))) if t.access_token == tokens.access_token => {
                    self.refresh(pin, v, &t).await
                }
                Ok(Some(_)) => {
                    self.release(lease_version).await;
                    continue;
                }
                Ok(None) => Err(CredError::NeedsReauth),
                Err(e) => Err(e),
            };
            self.release(lease_version).await;
            return match outcome {
                Ok(new) => {
                    *self.given.borrow_mut() = Some(new.access_token.clone());
                    Ok(Some(new.access_token))
                }
                Err(e) => Err(e),
            };
        }
        Err(CredError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use aes_gcm::{
        Aes256Gcm, KeyInit,
        aead::{Aead as _, Payload},
    };
    use serde_json::json;

    use super::*;
    use crate::{
        clock::{ManualClock, UnixMillis},
        envelope::AeadError,
        rng::TestRng,
        store::{MemStore, block_on_ready},
        upstream_oauth::AuthMethod,
    };

    struct Keys;
    impl Keys {
        fn cipher(k: &str) -> Result<Aes256Gcm, AeadError> {
            let b = match k {
                "k1" => 1u8,
                "k2" => 2,
                _ => return Err(AeadError),
            };
            Ok(Aes256Gcm::new(&[b; 32].into()))
        }
    }
    impl Aead for Keys {
        fn seal(&self, k: &str, n: &[u8; 12], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, AeadError> {
            Self::cipher(k)?
                .encrypt(n.into(), Payload { msg: pt, aad })
                .map_err(|_| AeadError)
        }
        fn open(&self, k: &str, n: &[u8; 12], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>, AeadError> {
            Self::cipher(k)?
                .decrypt(n.into(), Payload { msg: ct, aad })
                .map_err(|_| AeadError)
        }
    }

    #[derive(Default)]
    struct Fake {
        responses: RefCell<Vec<(u16, String)>>,
        posts: Cell<u32>,
        reauth: Cell<bool>,
        client_rejected: Cell<bool>,
        sleeps: Cell<u32>,
        /// Runs on the first sleep, like the other refresher finishing.
        on_sleep: RefCell<Option<Box<dyn Fn()>>>,
    }
    impl Refresher for Fake {
        async fn post_form(&self, _r: &FormRequest) -> Result<(u16, Vec<u8>), ()> {
            self.posts.set(self.posts.get() + 1);
            let (s, b) = self.responses.borrow_mut().remove(0);
            Ok((s, b.into_bytes()))
        }
        async fn sleep_ms(&self, _ms: u64) {
            self.sleeps.set(self.sleeps.get() + 1);
            if let Some(f) = self.on_sleep.borrow_mut().take() {
                f();
            }
        }
        async fn flag_reauth(&self, client_rejected: bool) {
            self.reauth.set(true);
            self.client_rejected.set(client_rejected);
        }
    }

    fn pin() -> Pin {
        Pin {
            resource: "https://mcp.example.com/mcp".into(),
            resource_origin: "https://mcp.example.com".into(),
            issuer: "https://mcp.example.com".into(),
            authorization_endpoint: "https://mcp.example.com/authorize".into(),
            token_endpoint: "https://mcp.example.com/token".into(),
            registration_endpoint: None,
            scopes: vec![],
            iss_supported: true,
            auth_methods: vec!["none".into()],
            cimd_supported: false,
        }
    }

    fn reg() -> ClientReg {
        ClientReg {
            client_id: "cid".into(),
            secret: None,
            method: AuthMethod::None,
        }
    }

    fn tokens(access: &str, expires_at_ms: u64) -> TokenSet {
        TokenSet {
            access_token: access.into(),
            refresh_token: Some("rt-1".into()),
            expires_at: UnixMillis(expires_at_ms),
            scope: None,
        }
    }

    fn store<'a>(
        s: &'a MemStore,
        rng: &'a TestRng,
        id: &'a str,
    ) -> CredStore<'a, MemStore, Keys, TestRng> {
        CredStore {
            store: s,
            sealer: Sealer {
                aead: &Keys,
                rng,
                active_key: "k1",
            },
            connection_id: id,
        }
    }

    const NOW: u64 = 10_000_000;

    fn token_json(access: &str, refresh: Option<&str>) -> String {
        let mut v = json!({"access_token":access,"token_type":"Bearer","expires_in":3600});
        if let Some(r) = refresh {
            v["refresh_token"] = json!(r);
        }
        v.to_string()
    }

    fn setup(first: TokenSet) -> (MemStore, TestRng, ManualClock, Fake, Pin) {
        let s = MemStore::default();
        let rng = TestRng::seeded(5);
        let clock = ManualClock::at(NOW);
        let cs = store(&s, &rng, "c-1");
        block_on_ready(cs.put_tokens(&first)).unwrap();
        block_on_ready(cs.put_client(&reg())).unwrap();
        (s, rng, clock, Fake::default(), pin())
    }

    fn store_with<'a>(
        s: &'a MemStore,
        rng: &'a TestRng,
        id: &'a str,
        active: &'a str,
    ) -> CredStore<'a, MemStore, Keys, TestRng> {
        CredStore {
            store: s,
            sealer: Sealer {
                aead: &Keys,
                rng,
                active_key: active,
            },
            connection_id: id,
        }
    }

    #[test]
    fn migrate_moves_everything_without_waiting_for_a_refresh() {
        let (s, rng, _clock, _f, _pin) = setup(tokens("a1", NOW + 3_600_000));
        let under_k2 = store_with(&s, &rng, "c-1", "k2");
        assert!(block_on_ready(under_k2.needs_rotation()).unwrap());
        // Nothing refreshed, nothing used: the sweep alone re-seals both records.
        assert!(!block_on_ready(under_k2.migrate()).unwrap());
        for key in ["client", "tokens"] {
            let row =
                String::from_utf8(block_on_ready(s.get(key)).unwrap().unwrap().value).unwrap();
            assert!(row.starts_with("enc:v1:k2:"), "{key}: {row}");
        }
        // A record whose key is gone is reported, not skipped.
        let stale = MemStore::default();
        block_on_ready(store_with(&stale, &rng, "c-2", "k1").put_client(&reg())).unwrap();
        let only_k2 = CredStore {
            store: &stale,
            sealer: Sealer {
                aead: &OnlyK2,
                rng: &rng,
                active_key: "k2",
            },
            connection_id: "c-2",
        };
        assert!(block_on_ready(only_k2.migrate()).is_err());
    }

    #[test]
    fn rotation_drill_old_records_open_use_migrates_them_and_a_removed_key_fails_cleanly() {
        // Written under k1 (the setup helper seals with k1).
        let (s, rng, _clock, _f, _pin) = setup(tokens("a1", NOW + 3_600_000));
        let under_k2 = store_with(&s, &rng, "c-1", "k2");
        assert!(block_on_ready(under_k2.needs_rotation()).unwrap());
        // With k2 active, the old record still opens, and reading the client re-seals it.
        assert_eq!(
            block_on_ready(under_k2.client())
                .unwrap()
                .unwrap()
                .client_id,
            "cid"
        );
        let client_row =
            String::from_utf8(block_on_ready(s.get("client")).unwrap().unwrap().value).unwrap();
        assert!(client_row.starts_with("enc:v1:k2:"), "{client_row}");
        // The tokens migrate when they are rewritten (a refresh, a new authorization).
        assert!(block_on_ready(under_k2.needs_rotation()).unwrap());
        let t = block_on_ready(under_k2.tokens()).unwrap().unwrap().1;
        block_on_ready(under_k2.put_tokens(&t)).unwrap();
        assert!(!block_on_ready(under_k2.needs_rotation()).unwrap());
        // Now only k2 is configured: a record still under k1 fails closed, one under k2 opens.
        let only_k2 = CredStore {
            store: &s,
            sealer: Sealer {
                aead: &OnlyK2,
                rng: &rng,
                active_key: "k2",
            },
            connection_id: "c-1",
        };
        assert!(block_on_ready(only_k2.client()).unwrap().is_some());
        assert_eq!(
            block_on_ready(only_k2.tokens())
                .unwrap()
                .unwrap()
                .1
                .access_token,
            "a1"
        );
        let stale = MemStore::default();
        let old = store_with(&stale, &rng, "c-2", "k1");
        block_on_ready(old.put_client(&reg())).unwrap();
        let gone = CredStore {
            store: &stale,
            sealer: Sealer {
                aead: &OnlyK2,
                rng: &rng,
                active_key: "k2",
            },
            connection_id: "c-2",
        };
        assert_eq!(block_on_ready(gone.client()), Err(CredError::Unavailable));
    }

    struct OnlyK2;
    impl Aead for OnlyK2 {
        fn seal(&self, k: &str, n: &[u8; 12], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, AeadError> {
            if k != "k2" {
                return Err(AeadError);
            }
            Keys.seal(k, n, aad, pt)
        }
        fn open(&self, k: &str, n: &[u8; 12], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>, AeadError> {
            if k != "k2" {
                return Err(AeadError);
            }
            Keys.open(k, n, aad, ct)
        }
    }

    #[test]
    fn a_fresh_token_is_used_without_a_refresh() {
        let (s, rng, clock, f, pin) = setup(tokens("a1", NOW + 3_600_000));
        let m = TokenManager::new(store(&s, &rng, "c-1"), Some(&pin), &clock, &f);
        assert_eq!(
            block_on_ready(m.bearer(false)).unwrap().as_deref(),
            Some("a1")
        );
        assert_eq!(f.posts.get(), 0);
    }

    #[test]
    fn a_connection_without_a_pin_has_no_bearer() {
        let (s, rng, clock, f, _) = setup(tokens("a1", NOW));
        let m = TokenManager::new(store(&s, &rng, "c-1"), None, &clock, &f);
        assert_eq!(block_on_ready(m.bearer(false)).unwrap(), None);
    }

    #[test]
    fn an_expiring_token_is_refreshed_once_and_stored_sealed() {
        let (s, rng, clock, f, pin) = setup(tokens("a1", NOW + 30_000));
        f.responses
            .borrow_mut()
            .push((200, token_json("a2", Some("rt-2"))));
        let m = TokenManager::new(store(&s, &rng, "c-1"), Some(&pin), &clock, &f);
        assert_eq!(
            block_on_ready(m.bearer(false)).unwrap().as_deref(),
            Some("a2")
        );
        assert_eq!(
            block_on_ready(m.bearer(false)).unwrap().as_deref(),
            Some("a2")
        );
        assert_eq!(f.posts.get(), 1);
        let (_, t) = block_on_ready(store(&s, &rng, "c-1").tokens())
            .unwrap()
            .unwrap();
        assert_eq!(
            t.refresh_token.as_deref(),
            Some("rt-2"),
            "the rotated refresh token is kept"
        );
        let raw = block_on_ready(s.get(TOKENS)).unwrap().unwrap().value;
        let raw = String::from_utf8(raw).unwrap();
        assert!(raw.starts_with("enc:v1:k1:"));
        assert!(!raw.contains("a2") && !raw.contains("rt-2"));
        let lease = block_on_ready(s.get(LEASE)).unwrap().unwrap();
        assert_eq!(lease.value, b"0", "the lease is released");
    }

    #[test]
    fn a_response_without_a_new_refresh_token_keeps_the_old_one() {
        let (s, rng, clock, f, pin) = setup(tokens("a1", NOW));
        f.responses.borrow_mut().push((200, token_json("a2", None)));
        let m = TokenManager::new(store(&s, &rng, "c-1"), Some(&pin), &clock, &f);
        block_on_ready(m.bearer(false)).unwrap();
        let (_, t) = block_on_ready(store(&s, &rng, "c-1").tokens())
            .unwrap()
            .unwrap();
        assert_eq!(t.refresh_token.as_deref(), Some("rt-1"));
    }

    #[test]
    fn after_a_401_the_token_is_refreshed_unless_someone_else_already_did() {
        let (s, rng, clock, f, pin) = setup(tokens("a1", NOW + 3_600_000));
        f.responses
            .borrow_mut()
            .push((200, token_json("a2", Some("rt-2"))));
        let m = TokenManager::new(store(&s, &rng, "c-1"), Some(&pin), &clock, &f);
        assert_eq!(
            block_on_ready(m.bearer(false)).unwrap().as_deref(),
            Some("a1")
        );
        assert_eq!(
            block_on_ready(m.bearer(true)).unwrap().as_deref(),
            Some("a2")
        );
        assert_eq!(f.posts.get(), 1);

        // Another request refreshed after ours handed out a2: the forced call takes theirs.
        block_on_ready(store(&s, &rng, "c-1").put_tokens(&tokens("a3", NOW + 3_600_000))).unwrap();
        assert_eq!(
            block_on_ready(m.bearer(true)).unwrap().as_deref(),
            Some("a3")
        );
        assert_eq!(f.posts.get(), 1, "no second refresh");
    }

    #[test]
    fn a_dead_refresh_token_needs_reauthorization_and_keeps_the_old_record() {
        let (s, rng, clock, f, pin) = setup(tokens("a1", NOW));
        f.responses
            .borrow_mut()
            .push((400, json!({"error":"invalid_grant"}).to_string()));
        let m = TokenManager::new(store(&s, &rng, "c-1"), Some(&pin), &clock, &f);
        assert_eq!(block_on_ready(m.bearer(false)), Err(CredError::NeedsReauth));
        assert!(f.reauth.get());
        assert_eq!(block_on_ready(s.get(LEASE)).unwrap().unwrap().value, b"0");
    }

    #[test]
    fn a_refused_registration_needs_authorization_and_says_so() {
        let (s, rng, clock, f, pin) = setup(tokens("a1", NOW));
        f.responses
            .borrow_mut()
            .push((401, json!({"error":"invalid_client"}).to_string()));
        let m = TokenManager::new(store(&s, &rng, "c-1"), Some(&pin), &clock, &f);
        assert_eq!(block_on_ready(m.bearer(false)), Err(CredError::NeedsReauth));
        assert!(f.reauth.get() && f.client_rejected.get());
    }

    #[test]
    fn other_failures_are_unavailable_not_reauth() {
        let (s, rng, clock, f, pin) = setup(tokens("a1", NOW));
        f.responses.borrow_mut().push((503, "oops".into()));
        let m = TokenManager::new(store(&s, &rng, "c-1"), Some(&pin), &clock, &f);
        assert_eq!(block_on_ready(m.bearer(false)), Err(CredError::Unavailable));
        assert!(!f.reauth.get());
    }

    #[test]
    fn nothing_stored_or_no_refresh_token_needs_reauthorization() {
        let s = MemStore::default();
        let rng = TestRng::seeded(5);
        let clock = ManualClock::at(NOW);
        let f = Fake::default();
        let pin = pin();
        let m = TokenManager::new(store(&s, &rng, "c-1"), Some(&pin), &clock, &f);
        assert_eq!(block_on_ready(m.bearer(false)), Err(CredError::NeedsReauth));
        let mut t = tokens("a1", NOW);
        t.refresh_token = None;
        block_on_ready(store(&s, &rng, "c-1").put_tokens(&t)).unwrap();
        block_on_ready(store(&s, &rng, "c-1").put_client(&reg())).unwrap();
        assert_eq!(block_on_ready(m.bearer(false)), Err(CredError::NeedsReauth));
        assert_eq!(f.posts.get(), 0);
    }

    #[test]
    fn a_held_lease_makes_the_second_caller_wait_and_use_the_first_ones_token() {
        let s: &'static MemStore = Box::leak(Box::default());
        let rng: &'static TestRng = Box::leak(Box::new(TestRng::seeded(5)));
        let clock = ManualClock::at(NOW);
        let f = Fake::default();
        let pin = pin();
        block_on_ready(store(s, rng, "c-1").put_tokens(&tokens("a1", NOW))).unwrap();
        block_on_ready(store(s, rng, "c-1").put_client(&reg())).unwrap();
        // Someone else holds the lease.
        block_on_ready(s.compare_and_swap(LEASE, None, (NOW + 20_000).to_string().into_bytes()))
            .unwrap();
        *f.on_sleep.borrow_mut() = Some(Box::new(move || {
            // They finish: new tokens, lease released.
            block_on_ready(store(s, rng, "c-1").put_tokens(&tokens("a2", NOW + 3_600_000)))
                .unwrap();
            block_on_ready(s.compare_and_swap(LEASE, Some(1), b"0".to_vec())).unwrap();
        }));
        let m = TokenManager::new(store(s, rng, "c-1"), Some(&pin), &clock, &f);
        assert_eq!(
            block_on_ready(m.bearer(false)).unwrap().as_deref(),
            Some("a2")
        );
        assert_eq!(f.posts.get(), 0, "the waiter never posts");
        assert_eq!(f.sleeps.get(), 1);
    }

    #[test]
    fn an_expired_lease_is_taken_over_and_a_stuck_one_gives_up() {
        let (s, rng, clock, f, pin) = setup(tokens("a1", NOW));
        block_on_ready(s.compare_and_swap(LEASE, None, (NOW - 1).to_string().into_bytes()))
            .unwrap();
        f.responses
            .borrow_mut()
            .push((200, token_json("a2", Some("rt-2"))));
        let m = TokenManager::new(store(&s, &rng, "c-1"), Some(&pin), &clock, &f);
        assert_eq!(
            block_on_ready(m.bearer(false)).unwrap().as_deref(),
            Some("a2")
        );

        let (s, rng, clock, f, pin) = setup(tokens("a1", NOW));
        block_on_ready(s.compare_and_swap(LEASE, None, (NOW + 20_000).to_string().into_bytes()))
            .unwrap();
        let m = TokenManager::new(store(&s, &rng, "c-1"), Some(&pin), &clock, &f);
        assert_eq!(block_on_ready(m.bearer(false)), Err(CredError::Unavailable));
        assert_eq!(f.sleeps.get() as usize, MAX_WAITS);
    }

    #[test]
    fn a_sealed_record_moved_to_another_connection_does_not_open() {
        let (s, rng, clock, f, pin) = setup(tokens("a1", NOW + 3_600_000));
        let m = TokenManager::new(store(&s, &rng, "c-2"), Some(&pin), &clock, &f);
        assert_eq!(block_on_ready(m.bearer(false)), Err(CredError::Unavailable));
        let c = store(&s, &rng, "c-2");
        assert!(block_on_ready(c.client()).is_err());
    }
}
