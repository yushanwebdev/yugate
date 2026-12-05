---
status: active # active | superseded
date: 2026-12-06
superseded_by: # ADR-NNNN, when superseded
---

# ADR-0002: No token passthrough; harness tokens, admin sessions and browser sessions are separate systems

## Context

The MCP specification forbids token passthrough ("MCP servers MUST NOT accept or transit any other
tokens") and requires audience validation. yugate has three kinds of caller: harnesses (OAuth
clients, many, some registered by Dynamic Client Registration with self-declared names); the
owner's own tools (the `yugate` command line in 001, the panel in 002), which change connections,
credentials and profiles; and the owner's browser on yugate's own pages (consent, upstream
sign-in, reconnect). The 2026-12-06 red team showed that minting an admin session on the consent
path blurs these, and that a loopback CLI login without a passkey on the page, strict port
handling and single-use codes lets a local process or a malicious site obtain an admin session.

## Decision

- A harness token is accepted only at `/mcp`, only for audience `<issuer>/mcp`, and is never sent
  anywhere. Every upstream request is built from scratch with the connection's own credential; no
  header of the harness request is copied upstream, and a call whose arguments contain the
  presented harness token is refused.
- Admin sessions (`admin_sessions`, 256-bit random, stored hashed, 15 minutes idle, 12 hours
  absolute, `auth_at` recorded) are accepted only by the admin API. Any changing admin call needs
  `auth_at` within 10 minutes, else 401 `step_up_required`.
- Browser sessions (`browser_sessions`, `__Host-` cookie, 15 minutes idle) are accepted only by
  yugate's HTML pages; every browser POST requires `Origin` equal to the issuer. Consent approval,
  upstream sign-in start and reconnect each still need their own passkey assertion bound to what
  is being approved.
- The CLI gets an admin session by loopback sign-in: it binds `127.0.0.1:<port>` before opening
  the browser; `/cli/login` accepts `port` only as `^[0-9]{4,5}$` in 1024–65535 and builds and
  asserts `http://127.0.0.1:<port>/callback`; the page shows that port and takes a passkey
  assertion; the one-time code lives 60 seconds, needs PKCE `S256`, is bound to the browser
  session, and its reuse revokes the admin session it issued. The CLI keeps the session in a 0600
  file in a 0700 directory and refuses wider permissions.
- The first-passkey setup is consumed once, transactionally, and never reopens: `setup.consumed_at`
  is part of every backup and restore.

## Why not the obvious alternative

- **Making the CLI another OAuth client of the same authorization server** (one token system):
  the CLI would show up as a harness, be cut off by 003's kill switch, and an admin-capable token
  would differ from a harness token only by audience, one mistake away from being accepted at
  `/mcp`. Admin access also needs a different life (15 minutes idle, step-up) from a harness's.
- **Device-code flow for the CLI:** the user code can be phished onto another device; the
  loopback redirect keeps the code on the owner's machine.
- **Minting an admin session when the owner signs in on the consent path:** any page bug would
  then hand out admin rights; browser sessions cannot call the admin API.
- **macOS Keychain for the CLI session via `security add-generic-password -w <value>`:** puts the
  token on a command line other local processes can read.
- **Forwarding the harness token upstream** (passthrough): forbidden by the spec and would let an
  upstream impersonate the owner to yugate.

## Consequences

Three session mechanisms to maintain. Tests enforce the separation (001 criterion 10: an admin
session at `/mcp` and a harness token at the admin API both get 401; malformed CLI ports, wrong
verifier, expired or reused codes and stale step-up are refused; the fixtures record no
yugate-issued token).
