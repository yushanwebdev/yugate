---
status: active # active | superseded
date: 2026-12-06
superseded_by: # ADR-NNNN, when superseded
---

# ADR-0008: Conformance runs pinned to 0.2.0-alpha.12 from the lockfile, through a test adapter, with a per-check baseline

## Context

On 2026-12-06 the npm `latest` tag of `@modelcontextprotocol/conformance` was 0.1.16, which
answers `Unknown spec version: 2026-07-28`. The pre-release 0.2.0-alpha.12 has frozen requirement
sets for 2026-07-28 (37 server scenarios) and 2025-11-25 (30), check-level baselines, stale-entry
failures, and two authorization-server scenarios. Its server scenarios send no `Authorization`
header and call the reference server's own tool names (`test_simple_text` and others), and they
include resources, prompts and other features outside yugate's scope. A scenario outside its
applicability window, or a check, can be skipped with exit code 0. The red team (2026-12-06) noted
that `npx <pkg>@<version>` resolves outside the lockfile and runs install scripts, and that the
vendored reference server was not verified.

## Decision

- `@modelcontextprotocol/conformance` 0.2.0-alpha.12 is an exact devDependency, installed with
  `npm ci --ignore-scripts` from the lockfile (integrity hashes) and run as
  `node_modules/.bin/conformance`. Never `npx`.
- The reference server is vendored under `test/fixtures/conformance-ref/` with a `SOURCE` file
  naming the repository, the commit tagged for 0.2.0-alpha.12 and the SHA-256 of each file; the
  check script verifies them before starting it.
- Run `--requirements 2026-07-28` and `--requirements 2025-11-25` against a test adapter
  (`scripts/conformance/adapter`) that adds a bearer token for profile `conf` and maps reference
  tool names to `conf__` names, with the reference server connected behind yugate as `conf`.
  The adapter passes `Host` and `Origin` through unchanged except its own host.
- `scripts/conformance/baseline.yaml` lists only `<scenario>:<check-id>` entries or whole
  scenarios outside 001's scope, each with a comment naming the Out of scope line. The check
  script parses the `-o` results and fails on a missing scenario or a skipped check not in
  `scripts/conformance/allowed-skips.yaml`.

## Why not the obvious alternative

- **`npx @modelcontextprotocol/conformance` (latest):** does not test 2026-07-28 at all.
- **`npx` with an exact version:** bypasses the lockfile's integrity and `--ignore-scripts`.
- **Running the suite straight at `/mcp`:** every scenario gets 401, and the tool scenarios fail
  on names a gateway can never have; a whole-scenario baseline would then hide everything.
- **Removing the prefix for the `conf` connection:** would put a special case into the production
  name mapping (ADR-0007) to please a test.

## Consequences

The adapter is test code that could mask a bug: it only adds one header and rewrites names, and
the end-to-end tests check prefixed names directly in all three protocol revisions. When a stable
conformance release supports 2026-07-28, move to it and re-derive the baseline; a baselined check
that starts passing fails the run until its entry is removed.
