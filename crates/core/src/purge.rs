//! Housekeeping for the key-value table (threat T19: unbounded growth from
//! unauthenticated endpoints). The `kv` table has no expiry column, so each
//! record carries its own timestamp inside its JSON value and the daily
//! scheduled run deletes what is long past use.
//!
//! The cutoffs are far beyond the live lifetimes (60 s codes, 10 minute consent
//! requests, 1 hour rate-limit windows), so the purge never decides validity:
//! the request path still checks expiry itself. The audit table is append-only
//! and is not touched here.

use crate::clock::UnixMillis;

const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;

/// One delete statement. `sql` takes a single `?` bound to `cutoff_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Purge {
    pub what: &'static str,
    pub sql: &'static str,
    pub cutoff_ms: u64,
}

/// What to delete at `now`.
#[must_use]
pub fn plan(now: UnixMillis) -> [Purge; 4] {
    let ago = |ms: u64| now.0.saturating_sub(ms);
    [
        Purge {
            what: "authorization codes",
            sql: "DELETE FROM kv WHERE key LIKE 'code:%' AND json_extract(value, '$.issued_at') < ?",
            cutoff_ms: ago(DAY),
        },
        Purge {
            what: "consent requests",
            sql: "DELETE FROM kv WHERE key LIKE 'consent:%' AND json_extract(value, '$.created_at') < ?",
            cutoff_ms: ago(DAY),
        },
        Purge {
            what: "rate-limit windows",
            sql: "DELETE FROM kv WHERE key LIKE 'rl:%' AND json_extract(value, '$.start_ms') < ?",
            cutoff_ms: ago(2 * HOUR),
        },
        // Approved clients stay. A row with no timestamp (created_at 0, from before
        // the field existed) is never purged.
        Purge {
            what: "unapproved registered clients",
            sql: "DELETE FROM kv WHERE key LIKE 'client:dcr-%' AND json_extract(value, '$.approved') = 0 AND json_extract(value, '$.created_at') BETWEEN 1 AND ?",
            cutoff_ms: ago(7 * DAY),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cutoffs_are_far_behind_the_live_lifetimes() {
        let now = UnixMillis(10 * DAY);
        let p = plan(now);
        assert_eq!(p[0].cutoff_ms, 9 * DAY);
        assert_eq!(p[2].cutoff_ms, 10 * DAY - 2 * HOUR);
        assert_eq!(p[3].cutoff_ms, 3 * DAY);
        assert!(p[0].cutoff_ms < now.0 - crate::code::CODE_TTL_SECS * 1000);
        assert!(p[1].cutoff_ms < now.0 - crate::consent::CONSENT_TTL_SECS * 1000);
        for s in p {
            assert_eq!(s.sql.matches('?').count(), 1, "{}", s.what);
            assert!(s.sql.starts_with("DELETE FROM kv WHERE key LIKE '"));
        }
    }

    #[test]
    fn early_clock_does_not_underflow() {
        assert!(plan(UnixMillis(5)).iter().all(|p| p.cutoff_ms == 0));
    }
}
