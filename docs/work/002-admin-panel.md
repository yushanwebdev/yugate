---
status: open # open | building | shipped | dropped
created: 2026-12-06
shipped: # YYYY-MM-DD, set by release
---

# 002: Admin panel to manage upstreams, harnesses and access

## Outcome

The owner manages everything yugate holds (upstream servers and their credentials, connected
harnesses, which tools each harness may use, and a record of every tool call) from a
passkey-protected web panel, without editing files or using the command line.

## Signal

`scripts/check-002.sh` exits 0. The build creates it. It starts the gateway locally with the 001
fixture upstreams and runs:

1. A browser end-to-end suite (headless, with a virtual WebAuthn authenticator) with one test per
   acceptance criterion below, driving the panel as the owner and checking the effect through a
   scripted MCP client where the criterion changes what a harness sees.
2. A route audit: every panel page and panel API route, requested without a session, returns 401
   or a redirect to sign-in; every state-changing request without a valid CSRF token returns 403;
   every panel response carries a Content Security Policy with `frame-ancestors 'none'`, and the
   session cookie is `__Host-` prefixed, `Secure`, `HttpOnly` and `SameSite`.
3. The 001 secret scan, extended to every panel response: no canary secret appears in any page,
   API response or log line.

Pass: exit code 0. Fail: any other exit code, with the failing test printed.

## Acceptance criteria

- [ ] 1. The owner signs in to the panel with a passkey only. The session ends after 15 minutes
      idle, and removing an upstream, approving a harness or exporting data asks for the passkey again.
- [ ] 2. The owner adds an upstream by its URL. The panel finds out how it authenticates (OAuth
      through its Protected Resource Metadata, or an API key), runs the sign-in or takes the key,
      and shows the upstream as connected with its tool count. A URL that is not HTTPS, or that
      resolves to a private address, is refused with a message saying why.
- [ ] 3. The upstream list shows each upstream's status (connected, needs sign-in, failing), when
      its credential expires, and its tools. The owner can reconnect, disable and remove an
      upstream; removing it deletes its stored credentials.
- [ ] 4. Secrets are write-only: after an API key or token is saved, the panel never shows it
      again, only that one is set and when; the owner can replace it.
- [ ] 5. The harness list shows every client that has been approved: its name, client ID, how it
      registered, redirect URI, and when it was first and last seen. Revoking one makes its very
      next request fail with 401 and removes its refresh tokens.
- [ ] 6. For each harness the owner picks which upstreams and which tools it may use. The next
      `tools/list` from that harness shows only those, and a call to any other tool is refused.
- [ ] 7. The activity log lists every tool call: time, harness, upstream, tool, outcome and
      duration, filterable by each. It records that arguments were sent, not their values.
      Entries older than 90 days are deleted.
- [ ] 8. For each target harness (Claude Code, Codex CLI, Claude Desktop, Antigravity), the
      panel shows the exact command or setting to connect it to yugate, ready to copy.

## Out of scope

- Approval of individual tool calls, tool-change detection, the kill switch, backup and key
  rotation (003).
- Alerts sent outside the panel (email, push, chat).
- More than one user, roles or sharing.
- Editing upstream servers' own settings; the panel manages only yugate's connection to them.

## Needs

- 001 shipped: the gateway, its sign-in, its credential store and its fixtures: **missing**, owner: build.
- A headless browser runner with WebAuthn virtual authenticator support (Playwright or similar)
  installable from npm: **present** (npm reachable), owner: build.
- The owner's domain and hosting from 001, for the live panel: **missing**, owner: user.
- The exact connect command or setting for each target harness, checked against each harness's
  current docs at build time: **missing**, owner: build.

## Decisions

Written by pilot: each question put to the user, the answer, and the date.

## Plan

Written by deepen: steps as vertical slices, the outside check, the target, risks and their cover.

## Evidence

Written by build: the commands run and their output, per acceptance criterion, and what was not verified.

## Review

Written by cross-review: findings with evidence, and the verdict.

## Shipped

Written by release: what was released, where, and the signal's result afterwards.
