---
status: active # active | superseded
date: 2026-12-06
superseded_by: # ADR-NNNN, when superseded
---

# ADR-0002: No token passthrough; harness tokens and admin sessions are separate systems

## Context

The MCP specification forbids token passthrough ("MCP servers MUST NOT accept or transit any other
tokens") and requires audience validation. yugate has two kinds of caller: harnesses (OAuth
clients, many, some registered by Dynamic Client Registration with self-declared names) and the
owner's own tools (the `yugate` command line in 001, the panel in 002), which change connections,
credentials and profiles.

## Decision

- A harness token is accepted only at `/mcp`, only for audience `<issuer>/mcp`, and is never sent
  anywhere. Every upstream request is built from scratch with the connection's own credential; no
  header of the harness request is copied upstream.
- The owner's command line and panel use admin sessions from yugate's own `admin_sessions` table
  (256-bit random, stored hashed, short-lived), obtained only through a passkey sign-in; the CLI
  gets one through a loopback redirect with PKCE. Admin sessions are not OAuth grants and are
  never accepted at `/mcp`; harness tokens are never accepted by the admin API.

## Why not the obvious alternative

- **Making the CLI another OAuth client of the same authorization server** (one token system):
  the CLI would show up as a harness, be cut off by 003's kill switch, and an admin-capable token
  would differ from a harness token only by audience, one mistake away from being accepted at
  `/mcp`. Admin access also needs a different life (15 minutes idle, step-up) from a harness's.
- **Device-code flow for the CLI:** the user code can be phished onto another device; the
  loopback redirect keeps the code on the owner's machine.
- **Forwarding the harness token upstream** (passthrough): forbidden by the spec and would let an
  upstream impersonate the owner to yugate.

## Consequences

Two session mechanisms to maintain. Tests enforce the separation (attack suite, criterion 10: an
admin session at `/mcp` and a harness token at the admin API both get 401; the fixtures record no
yugate-issued token).
