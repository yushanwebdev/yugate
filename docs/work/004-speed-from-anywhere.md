---
status: open # open | building | shipped | dropped
created: 2026-12-06
shipped: # YYYY-MM-DD, set by release
---

# 004: Fast from anywhere: cold start and Durable Object placement

## Outcome

A tool call through yugate feels no slower than calling the upstream directly: the first call after the gateway has
idled and every warm call add only a small, measured amount of time, wherever the owner works from.

## Signal

`scripts/check-001.sh --deployed https://gate.yushanweb.dev --cold-start` passes `deployed-cold-start` (at most 300 ms
over the warm baseline) and `deployed-latency-warm` (p95 at most 15 ms) when run from a client near the Durable Object,
and the same run from the owner's usual location (Sri Lanka, edge colo CMB) records both figures in Evidence.

## Known so far

From 001 Evidence (Plan step 11, 2026-12-06), measured from Sri Lanka:

- Cold start: 435 ms over a 206 ms fresh-connection warm baseline (wall 2031 ms, GitHub 1390 ms). Unprofiled: isolate
  start, object wake, key unwrap, upstream SDK client and catalog load are the candidates.
- Warm: 52 ms p50, 131 ms p95 added per call; the edge round trip alone was 54 ms. Most of it is likely the hop from the
  CMB edge to the Durable Object's location, which is not known yet. GitHub's own time was a 525 ms median, so the
  object's distance to the upstream matters too.
- Inside the Worker, Server-Timing cannot measure either: the Workers clock advances only on I/O.

## Questions for the owner

- Where should the Durable Object live: near the owner, or near the upstreams (most are in the US)? A location hint
  fixes it only for a new object, so moving it means re-creating state (passkey, grants, connections).

## Decisions

## Plan

## Evidence

## Review

## Shipped
