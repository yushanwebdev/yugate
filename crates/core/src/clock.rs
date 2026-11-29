//! Injected time. The core never reads the system clock.

use std::cell::Cell;

/// Milliseconds since the Unix epoch.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(transparent)]
pub struct UnixMillis(pub u64);

impl UnixMillis {
    #[must_use]
    pub fn plus_secs(self, secs: u64) -> Self {
        Self(self.0.saturating_add(secs.saturating_mul(1000)))
    }

    /// True when `self` is at or after `deadline`. Expiry boundaries are
    /// inclusive: a code issued with a 60 s lifetime is dead at exactly 60 s.
    #[must_use]
    pub fn reached(self, deadline: UnixMillis) -> bool {
        self >= deadline
    }
}

pub trait Clock {
    fn now(&self) -> UnixMillis;
}

/// A clock tests can set and advance.
#[derive(Debug, Default)]
pub struct ManualClock(Cell<u64>);

impl ManualClock {
    #[must_use]
    pub fn at(ms: u64) -> Self {
        Self(Cell::new(ms))
    }

    pub fn advance_secs(&self, secs: u64) {
        self.0
            .set(self.0.get().saturating_add(secs.saturating_mul(1000)));
    }
}

impl Clock for ManualClock {
    fn now(&self) -> UnixMillis {
        UnixMillis(self.0.get())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_boundary_is_inclusive() {
        let clock = ManualClock::at(1_000);
        let deadline = clock.now().plus_secs(60);
        clock.advance_secs(59);
        assert!(!clock.now().reached(deadline));
        clock.advance_secs(1);
        assert!(clock.now().reached(deadline));
    }
}
