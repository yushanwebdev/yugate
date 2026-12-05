---
status: open # open | building | shipped | dropped
created: 2026-12-06
shipped: # YYYY-MM-DD, set by release
---

# 003: Guardrails against changed tools, risky calls and compromise

## Outcome

No upstream server or harness can act beyond what the owner approved: a connection's tool whose
definition changes is held until the owner approves the change, tools the owner marks as risky run
only after the owner approves each call with a passkey, and one switch cuts every harness off at
once and can be undone.

## Signal

`scripts/check-003.sh` exits 0. The build creates it. Like 001, it runs the gateway locally under
`wrangler dev --local` and needs no Cloudflare account or login. It starts the 001 fixtures,
connections and profiles plus a fixture upstream server that can change its tools on command,
connected as `mutfix` in profile `work`, and runs these scenarios with scripted modern and legacy
clients (one approved for `work`, one for `personal`) and a virtual WebAuthn authenticator:

1. Changed tool: the fixture changes a tool's description, then its input schema, then adds a new
   tool. Each time the changed or new tool is absent from `tools/list` and calls to it are refused
   until the owner approves the change in the panel; after approval it is listed and callable.
2. Per-call approval: a `keyfix` tool set to "ask" for profile `work` returns a URL-mode
   elicitation to a `work` client that supports it; the call runs only after the owner approves on
   the yugate page with a passkey, and is refused after a decline, after a timeout, or when the
   client replies "accept" without the owner approving. A client without URL-mode elicitation gets
   a refusal pointing to the panel's approval queue, and the call runs on retry once approved
   there. The same tool called by the `personal` client runs without approval. A tool set to
   "deny" is never listed or run.
3. Kill switch: once switched on, every MCP request from every harness gets 401 within one second
   and all harness refresh tokens stop working; once switched off, harnesses work again after
   signing in.
4. Backup and key rotation: an encrypted export, restored into an empty gateway, gives the same
   connections, profiles, harnesses and policies, with calls working; rotating the encryption key
   leaves every connection working and the old key unable to decrypt the stored data.
5. Alerts: each event in criterion 5 appears in the panel's alert list.

Pass: exit code 0. Fail: any other exit code, with the failing scenario printed.

## Acceptance criteria

- [ ] 1. yugate records each connection's tool definitions when the owner first approves them,
      and a later change to a tool's name, description or schema, or a new tool, is held back from
      every harness until the owner reviews the difference in the panel and approves it.
- [ ] 2. The owner sets each tool to allow, ask or deny, for one profile or for all profiles; a
      setting for one profile overrides the one for all profiles. New tools default to ask. Deny
      hides the tool.
- [ ] 3. An "ask" call runs only after the owner approves that exact call (harness, profile,
      connection, tool and arguments shown) on a yugate page with a passkey. Approval that comes
      only through the harness is never enough.
- [ ] 4. A kill switch in the panel, also reachable from the `yugate` command line after a passkey
      sign-in, refuses every harness at once and revokes their tokens; turning it off restores
      service after each harness signs in again.
- [ ] 5. The panel alerts the owner when a new harness asks to register, a connection's tool
      changes, a call is refused by policy or because the tool is outside the harness's profile,
      or sign-in fails repeatedly.
- [ ] 6. The owner can export an encrypted backup, restore it, and rotate the encryption key
      without reconnecting any connection.

## Out of scope

- Inspecting or rewriting tool results for prompt injection.
- Alerts sent outside the panel (email, push, chat).
- Rate limits and spending caps per harness or per profile.
- Hardware-backed key storage beyond what Cloudflare Workers secrets offer.

## Needs

- 001 and 002 shipped: **missing**, owner: build.
- A fixture upstream server that can change its tool definitions on command: **missing**, owner: build.
- A harness that supports URL-mode elicitation, for a live check of per-call approval: **missing**
  (no target harness is confirmed to support it as of 2026-12-06), owner: build to check at build
  time; the panel approval queue covers harnesses without it.
- A safe place for the owner to keep the backup and its passphrase: **missing**, owner: user.

## Decisions

Written by pilot: each question put to the user, the answer, and the date.

- 2026-12-06 · Gate 1 · Where yugate runs → **Cloudflare, remote** (Workers + Durable Objects).
- 2026-12-06 · Gate 1 · How the owner signs in → **yugate's own passkeys** (passkey-only; yugate is its own OAuth authorization server).
- 2026-12-06 · Gate 1 · Domain → the owner **has a domain on Cloudflare**; which subdomain is not yet given (missing; owner: user; needed only at deploy, not for build or tests).
- 2026-12-06 · Gate 1 · Added scope → **profiles** and **connecting the same connector more than once** (e.g. `github-work` and `github-personal`, each with its own credential).
- 2026-12-06 · Gate 1 · What a profile is → **a named set of connections** (e.g. `work`, `personal`). A harness sees only its profile's tools. One connection may belong to several profiles. Single owner.
- 2026-12-06 · Gate 1 · How a harness picks its profile → **chosen on the consent page**, one gateway URL. The grant (and its tokens) is bound to that profile; changing it means re-approving.
- 2026-12-06 · Gate 1 · Cursor / Gemini CLI as live-check targets → **neither**. Targets stay Claude Code, Codex CLI, Claude Desktop, Antigravity. User asked why they were offered; answered (popular, not installed; Gemini CLI proves the Dynamic Client Registration fallback on a real client — the scripted legacy client covers it instead).
- 2026-12-06 · Gate 1 · Other scope offers (local stdio servers, resources and prompts, email or push alerts) → **not selected; stay out of scope**.
- 2026-12-06 · Gate 1 · Defaults (both protocol generations; DCR fallback behind consent; GitHub + Firecrawl first upstreams; log metadata only, 90 days; per-call approval by passkey on a yugate page; 15-min admin idle + step-up) → **approved**, with the profiles and multi-connection changes above.
- 2026-12-06 · Pilot (follows from gate 1, not put to user) · Tool limits are per **profile**, not per harness; 002's per-harness tool picker is dropped and 003's allow/ask/deny is per profile.
- 2026-12-06 · Pilot · The `yugate` CLI signs in to the remote gateway through a **browser passkey sign-in**; deepen picks the exact flow.
- 2026-12-06 · Pilot · The first passkey is registered only with a **one-time setup secret** created at deploy (stops whoever reaches the URL first from claiming it).
- 2026-12-06 · Pilot · New connections join `default` unless profiles are named; consent pre-selects `default`.
- 2026-12-06 · Pilot · The 001 CLI also manages profiles (the 001 end-to-end test needs two profiles before the panel exists).

## Plan

Written by deepen: steps as vertical slices, the outside check, the target, risks and their cover.

## Evidence

Written by build: the commands run and their output, per acceptance criterion, and what was not verified.

## Review

Written by cross-review: findings with evidence, and the verdict.

## Shipped

Written by release: what was released, where, and the signal's result afterwards.
