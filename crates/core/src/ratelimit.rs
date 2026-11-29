//! A fixed-window counter over a [`CasStore`] (control C35). Used for
//! /register today; limits on /token, /authorize and /revoke are deferred to M6. Exact under concurrency because every
//! increment is a compare-and-swap.

use serde::{Deserialize, Serialize};

use crate::{
    clock::Clock,
    store::{CasOutcome, CasStore},
};

#[derive(Serialize, Deserialize)]
struct Window {
    start_ms: u64,
    count: u32,
}

const ATTEMPTS: usize = 8;

/// Count one hit against `bucket`. Returns `true` if it is within `limit`
/// hits per `window_secs`. Fails closed (`false`) if the store keeps losing races.
pub async fn hit<S: CasStore>(
    store: &S,
    clock: &impl Clock,
    bucket: &str,
    limit: u32,
    window_secs: u64,
) -> Result<bool, S::Error> {
    Ok(hit_for(store, clock, bucket, limit, window_secs)
        .await?
        .is_ok())
}

/// Like [`hit`], but a refusal says how many seconds remain in the window. A caller
/// already over the limit costs a read only: the window row is not rewritten, so a
/// flood against a full bucket does not turn into store writes.
pub async fn hit_for<S: CasStore>(
    store: &S,
    clock: &impl Clock,
    bucket: &str,
    limit: u32,
    window_secs: u64,
) -> Result<Result<(), u64>, S::Error> {
    let key = format!("rl:{bucket}");
    for _ in 0..ATTEMPTS {
        let now = clock.now().0;
        let row = store.get(&key).await?;
        let (cur, version) = match &row {
            Some(r) => (
                serde_json::from_slice::<Window>(&r.value).ok(),
                Some(r.version),
            ),
            None => (None, None),
        };
        let next = match cur {
            Some(w) if now < w.start_ms.saturating_add(window_secs * 1000) => {
                if w.count >= limit {
                    let end = w.start_ms.saturating_add(window_secs * 1000);
                    return Ok(Err(end.saturating_sub(now).div_ceil(1000).max(1)));
                }
                Window {
                    start_ms: w.start_ms,
                    count: w.count.saturating_add(1),
                }
            }
            _ => Window {
                start_ms: now,
                count: 1,
            },
        };
        // A limit of zero refuses everything.
        let allowed = next.count <= limit;
        let value = serde_json::to_vec(&next).expect("serializes");
        if let CasOutcome::Written(_) = store.compare_and_swap(&key, version, value).await? {
            return Ok(if allowed { Ok(()) } else { Err(window_secs) });
        }
    }
    Ok(Err(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        clock::ManualClock,
        store::{MemStore, block_on_ready as run},
    };

    #[test]
    fn counts_per_bucket_and_resets() {
        let (s, c) = (MemStore::default(), ManualClock::at(10_000));
        for _ in 0..3 {
            assert!(run(hit(&s, &c, "a", 3, 60)).unwrap());
        }
        assert!(!run(hit(&s, &c, "a", 3, 60)).unwrap());
        assert!(
            run(hit(&s, &c, "b", 3, 60)).unwrap(),
            "other buckets are independent"
        );
        c.advance_secs(59);
        assert_eq!(run(hit_for(&s, &c, "a", 3, 60)).unwrap(), Err(1));
        assert!(!run(hit(&s, &c, "a", 3, 60)).unwrap());
        c.advance_secs(1);
        assert!(run(hit(&s, &c, "a", 3, 60)).unwrap(), "new window");
    }

    #[test]
    fn a_full_bucket_is_read_not_rewritten_and_says_when_to_retry() {
        let (s, c) = (MemStore::default(), ManualClock::at(10_000));
        for _ in 0..2 {
            run(hit_for(&s, &c, "a", 2, 3600)).unwrap().unwrap();
        }
        let version = run(s.get("rl:a")).unwrap().unwrap().version;
        c.advance_secs(100);
        for _ in 0..50 {
            assert_eq!(run(hit_for(&s, &c, "a", 2, 3600)).unwrap(), Err(3500));
        }
        assert_eq!(
            run(s.get("rl:a")).unwrap().unwrap().version,
            version,
            "refusals write nothing"
        );
    }
}
