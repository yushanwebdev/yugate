---
status: open # open | building | shipped | dropped
created: 2026-12-06
shipped: # YYYY-MM-DD, set by release
---

# 002: Admin panel to manage connections, profiles and harnesses

## Outcome

The owner manages everything yugate holds (connections and their credentials, profiles and the
connections in each, approved harnesses and the profile each one uses, and a record of every tool
call) from a passkey-protected web panel, without editing files or using the command line.

## Signal

`scripts/check-002.sh` exits 0. The build creates it. Like 001, it runs the gateway locally under
`wrangler dev --local` and needs no Cloudflare account or login. It starts the 001 fixture upstream
servers with the 001 connections (`oauthfix-work`, `oauthfix-home`, `keyfix`) and profiles
(`default`, `work`, `personal`), and runs:

1. A browser end-to-end suite (headless, with a virtual WebAuthn authenticator) with one test per
   acceptance criterion below, driving the panel as the owner and checking the effect through
   scripted MCP clients approved for different profiles wherever the criterion changes what a
   harness sees.
2. A route audit: every panel page and panel API route, requested without a session, returns 401
   or a redirect to sign-in; every state-changing request without a valid CSRF token returns 403;
   every panel response carries a Content Security Policy with `frame-ancestors 'none'`, and the
   session cookie is `__Host-` prefixed, `Secure`, `HttpOnly` and `SameSite`.
3. The 001 secret scan, extended to every panel response: no canary secret appears in any page,
   API response or log line.

Pass: exit code 0. Fail: any other exit code, with the failing test printed.

## Acceptance criteria

- [ ] 1. The owner signs in to the panel with a passkey only. The session ends after 15 minutes
      idle, and removing a connection, deleting a profile, approving a harness or exporting data
      asks for the passkey again.
- [ ] 2. The owner adds a connection by an upstream server's URL and a label. The panel finds out
      how the server authenticates (OAuth through its Protected Resource Metadata, or an API key),
      runs the sign-in or takes the key, and shows the connection as connected with its tool
      count. A server that already has a connection can be added again under another label with
      its own credential. A URL that is not HTTPS or that resolves to a private address, or a label
      already in use, is refused with a message saying why.
- [ ] 3. The connection list shows each connection's label, upstream server, status (connected,
      needs sign-in, failing), when its credential expires, its tools and the profiles it is in.
      The owner can reconnect, disable and remove a connection; removing it deletes its stored
      credential and takes it out of every profile. A label cannot be changed, because harnesses
      see it in tool names.
- [ ] 4. Secrets are write-only: after an API key or token is saved, the panel never shows it
      again, only that one is set and when; the owner can replace it.
- [ ] 5. The owner creates, renames and deletes profiles and adds or removes the connections in
      each. The next `tools/list` from every harness approved for that profile shows the change,
      and a call to a tool of a removed connection is refused. The `default` profile cannot be
      deleted. Deleting another profile first lists the harnesses approved for it and, once the
      owner confirms, revokes them.
- [ ] 6. The harness list shows every approved harness: its name, client ID, how it registered,
      redirect URI, its profile, and when it was first and last seen. Revoking one makes its very
      next request fail with 401 and removes its refresh tokens. To move a harness to another
      profile, the owner revokes it and approves it again on the consent page.
- [ ] 7. The activity log lists every tool call: time, harness, profile, connection, tool, outcome
      and duration, filterable by each. It records that arguments were sent, not their values.
      Entries older than 90 days are deleted.
- [ ] 8. For each target harness (Claude Code, Codex CLI, Claude Desktop, Antigravity), the
      panel shows the exact command or setting to connect it to yugate, ready to copy.

## Out of scope

- Allow, ask or deny per tool, approval of individual tool calls, tool-change detection, the kill
  switch, backup and key rotation (003).
- Picking single tools of a connection for a profile; a profile holds whole connections, and 003's
  deny hides single tools.
- Alerts sent outside the panel (email, push, chat).
- More than one user, roles or sharing.
- Editing upstream servers' own settings; the panel manages only yugate's connections to them.

## Needs

- 001 shipped: the gateway, its sign-in, connections, profiles, its credential store and its
  fixtures: **present** (shipped 2026-12-06), owner: build.
- A headless browser runner with WebAuthn virtual authenticator support (Playwright or similar)
  installable from npm: **present** (npm reachable), owner: build.
- The Cloudflare account and subdomain from 001, for the live panel only (the check script runs
  without them): **present** (`gate.yushanweb.dev`), owner: user.
- The exact connect command or setting for each target harness, checked against each harness's
  current docs at build time: **missing**, owner: build.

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
