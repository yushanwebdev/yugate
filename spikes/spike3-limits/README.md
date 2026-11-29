# Spike 3: Workers limits, concurrency and SSE through workers-rs

Prototype of the risky paths on workers-rs plus a scripted driver. Throwaway.

```
worker-build --release --panic-unwind          # nightly + rust-src, see CI
node scripts/fake-upstream.mjs &               # fake upstream (local; use an external host for the real run)
wrangler dev --local --port 8789 --var UPSTREAM:http://127.0.0.1:8790 &
node scripts/run.mjs                            # writes results/spike3.json
```

## Local result (workerd via `wrangler dev`, 2026-11-29)

All six blocking tests pass:

| Test | Result |
|---|---|
| 20 concurrent refreshes of one token, strict | 1 success, 1 live token, family revoked |
| 20 concurrent refreshes, D1 window | 2 successes (rotation + the one window use), 1 live token, family revoked |
| 10 concurrent calls with expired upstream token | 1 upstream refresh, all 10 calls got 200 |
| Crash between upstream refresh and write | 502, next call 409 `needs_reauth`, no second upstream refresh |
| 20 concurrent D1 code redemptions | exactly 1 row changed |
| Panic in one request | that request 500, 5 concurrent others 200, later requests 200 |

Measurements:

- Wasm bundle: 681 KB (release, `--panic-unwind`, no wasm-opt tuning).
- SSE: first byte at 4 to 7 ms; events arrive at their 400 ms cadence (no buffering) through both the runtime pass-through (`/sse-pass`) and a Rust re-emit (`/sse-relay`). A client abort reached the upstream in both. `/sse-pass` needs the `enable_request_signal` and `request_signal_passthrough` flags.
- Large bodies: streaming with a byte cap holds Wasm memory at 1.3 MB for 1/10/50 MB bodies. Buffering a 50 MB body grew linear memory to 120 MB and parsing it to 140 MB, over Workers' 128 MB isolate limit. Memory only grows, so later rows include earlier peaks.
- D1 conditional UPDATE: p50 1 ms, p95 2 ms locally (not representative of production latency).

## Findings that change the design

1. **`--panic-unwind` requires `RefUnwindSafe` Durable Object fields.** Any in-memory cell (such as the single-flight future) must be wrapped in `AssertUnwindSafe`, and recovery must not trust it after a panic. The stale-`refreshing`-row rule already covers this.
2. **Buffering a large upstream result is not survivable.** Result byte caps must apply while streaming, before any buffering or parsing. 50 MB buffered is over the isolate limit; the design's "lower the result byte cap" row is triggered. A cap of 8 MB streamed held memory flat.
3. **The D1-window concurrency outcome is "at most two 200s, one live token".** The test asserts one live token, not one 200.

## What this does NOT show (needs a deployed run on the Paid plan)

- Production CPU time, the six-simultaneous-connection limit and queueing: workerd locally ran 12 parallel fetches in one 300 ms round (wall 305 ms), which production will not.
- `global_fetch_strictly_public` behaviour and reachability of private ranges: needs a deployed Worker.
- Cold-start p95, Durable Object round trip from your region, D1 latency: local numbers are meaningless.
- Behaviour past the Worker request duration limits (the 65 s delay fault).
