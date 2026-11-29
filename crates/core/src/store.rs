//! Storage as the core sees it: versioned values and one write primitive,
//! compare-and-swap.
//!
//! Every single-use or rotate-once rule in the design (authorization codes,
//! consent requests, upstream state, refresh-token families) is expressed as
//! "swap only if the version is still what I read". The adapter maps this to
//! a D1 `UPDATE … WHERE version = ?` that must change exactly one row, or to a
//! `transactionSync` inside the owning Durable Object.
//!
//! Futures here are not `Send`: Workers isolates are single-threaded.

use std::{cell::RefCell, collections::BTreeMap};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Versioned {
    pub version: u64,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CasOutcome {
    /// The write happened; this is the new version.
    Written(u64),
    /// Someone else wrote first (or the key's presence differed from what
    /// the caller expected). Nothing was written.
    Conflict,
}

#[allow(async_fn_in_trait)]
pub trait CasStore {
    type Error: std::fmt::Debug;

    async fn get(&self, key: &str) -> Result<Option<Versioned>, Self::Error>;

    /// Write `value` only if the current version equals `expected`
    /// (`None` means "only if the key does not exist").
    async fn compare_and_swap(
        &self,
        key: &str,
        expected: Option<u64>,
        value: Vec<u8>,
    ) -> Result<CasOutcome, Self::Error>;
}

/// In-memory store for unit and property tests.
#[derive(Debug, Default)]
pub struct MemStore {
    rows: RefCell<BTreeMap<String, Versioned>>,
}

impl CasStore for MemStore {
    type Error = std::convert::Infallible;

    async fn get(&self, key: &str) -> Result<Option<Versioned>, Self::Error> {
        Ok(self.rows.borrow().get(key).cloned())
    }

    async fn compare_and_swap(
        &self,
        key: &str,
        expected: Option<u64>,
        value: Vec<u8>,
    ) -> Result<CasOutcome, Self::Error> {
        let mut rows = self.rows.borrow_mut();
        let current = rows.get(key).map(|v| v.version);
        if current != expected {
            return Ok(CasOutcome::Conflict);
        }
        let version = current.map_or(1, |v| v + 1);
        rows.insert(key.to_owned(), Versioned { version, value });
        Ok(CasOutcome::Written(version))
    }
}

/// Drive a future that never actually waits (like [`MemStore`]'s) to
/// completion. Test helper; panics if the future is not immediately ready.
#[doc(hidden)]
pub fn block_on_ready<F: std::future::Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => panic!("future was not immediately ready"),
    }
}

type Hook<'a> = Box<dyn FnOnce(&MemStore) + 'a>;

/// Test double: runs a hook (a competing writer) between a caller's read and
/// its first compare-and-swap, to exercise lost-race paths deterministically.
#[doc(hidden)]
pub struct RaceOnce<'a> {
    pub inner: &'a MemStore,
    pub hook: RefCell<Option<Hook<'a>>>,
}

impl CasStore for RaceOnce<'_> {
    type Error = std::convert::Infallible;

    async fn get(&self, key: &str) -> Result<Option<Versioned>, Self::Error> {
        self.inner.get(key).await
    }

    async fn compare_and_swap(
        &self,
        key: &str,
        expected: Option<u64>,
        value: Vec<u8>,
    ) -> Result<CasOutcome, Self::Error> {
        if let Some(h) = self.hook.borrow_mut().take() {
            h(self.inner);
        }
        self.inner.compare_and_swap(key, expected, value).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_only_once() {
        let s = MemStore::default();
        let a = block_on_ready(s.compare_and_swap("code:1", None, b"a".to_vec())).unwrap();
        let b = block_on_ready(s.compare_and_swap("code:1", None, b"b".to_vec())).unwrap();
        assert_eq!(a, CasOutcome::Written(1));
        assert_eq!(b, CasOutcome::Conflict);
    }

    #[test]
    fn stale_version_conflicts() {
        let s = MemStore::default();
        block_on_ready(s.compare_and_swap("k", None, b"v1".to_vec())).unwrap();
        let first = block_on_ready(s.compare_and_swap("k", Some(1), b"v2".to_vec())).unwrap();
        let second = block_on_ready(s.compare_and_swap("k", Some(1), b"v2'".to_vec())).unwrap();
        assert_eq!(first, CasOutcome::Written(2));
        assert_eq!(second, CasOutcome::Conflict);
        let got = block_on_ready(s.get("k")).unwrap().unwrap();
        assert_eq!(got.value, b"v2");
    }
}
