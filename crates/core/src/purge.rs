//! Housekeeping for the key-value table (threat T19: unbounded growth from
//! unauthenticated endpoints). The `kv` table has no expiry column, so each
//! record carries its own timestamp inside its JSON value and the daily
//! scheduled run deletes what is long past use.
//!
//! Each statement deletes at most [`BATCH`] rows and uses a key range (so it
//! walks only its own prefix, not the whole table); the worker repeats a
//! statement while it keeps filling a batch. A replayed authorization code more
//! than a day old finds no row and gets a plain `invalid_grant`, without the
//! family revoke a replay inside the day triggers; the code itself died after
//! 60 s, so the loss is a detection signal on a dead code, not an open door.
//!
//! The cutoffs are far beyond the live lifetimes (60 s codes, 10 minute consent
//! requests, 1 hour rate-limit windows), so the purge never decides validity:
//! the request path still checks expiry itself. The audit table is append-only
//! and is not touched here.

use crate::clock::UnixMillis;

const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;

/// Rows deleted per statement run.
pub const BATCH: u64 = 1000;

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
            sql: "DELETE FROM kv WHERE key IN (SELECT key FROM kv WHERE key >= 'code:' AND key < 'code;' AND json_extract(value, '$.issued_at') < ? LIMIT 1000)",
            cutoff_ms: ago(DAY),
        },
        Purge {
            what: "consent requests",
            sql: "DELETE FROM kv WHERE key IN (SELECT key FROM kv WHERE key >= 'consent:' AND key < 'consent;' AND json_extract(value, '$.created_at') < ? LIMIT 1000)",
            cutoff_ms: ago(DAY),
        },
        Purge {
            what: "rate-limit windows",
            sql: "DELETE FROM kv WHERE key IN (SELECT key FROM kv WHERE key >= 'rl:' AND key < 'rl;' AND json_extract(value, '$.start_ms') < ? LIMIT 1000)",
            cutoff_ms: ago(2 * HOUR),
        },
        // Approved clients stay. A row with no timestamp (created_at 0, from before
        // the field existed) is never purged.
        Purge {
            what: "unapproved registered clients",
            sql: "DELETE FROM kv WHERE key IN (SELECT key FROM kv WHERE key >= 'client:dcr-' AND key < 'client:dcr.' AND json_extract(value, '$.approved') = 0 AND json_extract(value, '$.created_at') BETWEEN 1 AND ? LIMIT 1000)",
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
            assert!(
                s.sql
                    .starts_with("DELETE FROM kv WHERE key IN (SELECT key FROM kv WHERE key >= '")
            );
            assert!(s.sql.ends_with(&format!("LIMIT {BATCH})")));
        }
    }

    #[test]
    fn early_clock_does_not_underflow() {
        assert!(plan(UnixMillis(5)).iter().all(|p| p.cutoff_ms == 0));
    }
}
