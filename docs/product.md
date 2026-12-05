# Product

## What it is

yugate is a personal MCP gateway. Today every AI coding harness (Claude Code, Codex, Cursor,
Antigravity, Claude Desktop and others) needs its own configuration and its own sign-in for every
MCP server, so switching harness means reconnecting everything. yugate holds the connections to the
owner's upstream MCP servers and their credentials in one place, and exposes them to any harness
through a single endpoint and a single sign-in, with strong security and an admin panel to manage it.

## Users

| User | What they're trying to do |
|---|---|
| Owner (one individual developer) | Connect each MCP server once, use all of them from whichever harness they pick, and keep control of what each harness can do |

## Core flows

The journeys that must keep working. Each should have an end-to-end test; link it.

| Flow | Steps (short) | Test |
|---|---|---|
| Connect a new harness | Add the yugate URL to the harness, approve it with a passkey, use every connected upstream's tools | `scripts/check-001.sh` |
| Connect an upstream once | Add the upstream, sign in to it or enter its key once; every harness sees its tools | `scripts/check-001.sh`, `scripts/check-002.sh` |
| Limit or revoke a harness | In the panel, pick the tools a harness may use, or revoke it | `scripts/check-002.sh` |
| Approve a risky call | A call to an "ask" tool waits until the owner approves it with a passkey | `scripts/check-003.sh` |

## Non-goals

- More than one user, teams, roles or sharing.
- Running local `stdio` MCP servers as upstreams (for now).
- Sampling, Roots and Logging, which MCP 2026-07-28 deprecates.
- Passing a harness's token through to an upstream, or giving a harness an upstream credential.
- Inspecting or rewriting tool results for prompt injection.

## Durable constraints

- Speaks MCP 2026-07-28 (stateless) and the `initialize`-based 2025-11-25 and 2025-06-18 on the same
  endpoint, because most harnesses still use the older revisions.
- Harness sign-in follows MCP authorization: OAuth 2.1 with PKCE, Protected Resource Metadata,
  audience-bound tokens, Client ID Metadata Documents preferred and Dynamic Client Registration kept
  only for harnesses that need it.
- Every new harness passes an owner consent page before it gets a token.
- The owner signs in with a passkey only.
- Upstream credentials are encrypted at rest, write-only in the panel, and never sent to a harness
  or written to a log.
- The activity log keeps call metadata, not argument values, for 90 days.

## Glossary

One name per concept, used the same way in conversation, tickets and code.
When the code name differs from the domain term, say so here.

| Term | Meaning | Name in code |
|---|---|---|
| Owner | The one person who runs yugate and approves everything | not in code yet |
| Harness | An AI agent app that connects to yugate as an MCP client, e.g. Claude Code or Codex | not in code yet (MCP calls it a client) |
| Upstream | An MCP server yugate connects to on the owner's behalf, e.g. GitHub or Notion | not in code yet |
| Upstream credential | The OAuth tokens or API key yugate holds for one upstream | not in code yet |
| Tool policy | Allow, ask or deny, set per tool and per harness | not in code yet |
| Kill switch | One action that refuses every harness at once | not in code yet |
