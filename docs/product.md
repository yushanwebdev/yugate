# Product

## What it is

yugate is a personal MCP gateway. Today every AI coding harness (Claude Code, Codex, Cursor,
Antigravity, Claude Desktop and others) needs its own configuration and its own sign-in for every
MCP server, so switching harness means reconnecting everything. yugate holds the owner's
connections to upstream MCP servers and their credentials in one place, groups them into profiles,
and exposes them to any harness through a single URL and a single passkey sign-in. Each harness
sees only the tools of the profile the owner picked for it. yugate runs on Cloudflare and has an
admin panel to manage it.

## Users

| User | What they're trying to do |
|---|---|
| Owner (one individual developer) | Connect each MCP server once (or once per account), use the right set of them from whichever harness they pick, and keep control of what each harness can do |

## Core flows

The journeys that must keep working. Each should have an end-to-end test; link it.

| Flow | Steps (short) | Test |
|---|---|---|
| Connect a new harness | Add the yugate URL to the harness, approve it with a passkey and pick its profile on the consent page, use that profile's tools | `scripts/check-001.sh` |
| Add a connection | Give an upstream server's URL and a label, sign in to it or enter its key once, put it in one or more profiles; every harness on those profiles sees its tools | `scripts/check-001.sh`, `scripts/check-002.sh` |
| Connect the same server twice | Add a second connection to the same upstream server under another label (e.g. `github-work`, `github-personal`) with its own credential; its tools carry its own label | `scripts/check-001.sh` |
| Manage profiles | Create a profile, add or remove connections; harnesses on it see the change on their next tool list | `scripts/check-001.sh`, `scripts/check-002.sh` |
| Revoke a harness or change its profile | In the panel, revoke the harness; to change its profile, approve it again and pick the new one | `scripts/check-002.sh` |
| Approve a risky call | A call to an "ask" tool waits until the owner approves it with a passkey | `scripts/check-003.sh` |

## Non-goals

- More than one user, teams, roles or sharing.
- Running local `stdio` MCP servers as connections (for now).
- Sampling, Roots and Logging, which MCP 2026-07-28 deprecates.
- Passing a harness's token through to an upstream server, or giving a harness a connection's
  credential.
- Inspecting or rewriting tool results for prompt injection.
- More than one profile per harness, or a separate gateway URL per profile.
- Signing in through an outside identity provider.
- Hosting anywhere other than Cloudflare.

## Durable constraints

- Runs on Cloudflare Workers with Durable Objects, on a subdomain of the owner's domain on
  Cloudflare. Every check script runs locally under `wrangler dev --local` and needs no Cloudflare
  account or login.
- Speaks MCP 2026-07-28 (stateless) and the `initialize`-based 2025-11-25 and 2025-06-18 on the same
  endpoint, because most harnesses still use the older revisions.
- yugate is its own OAuth authorization server. Harness sign-in follows MCP authorization: OAuth
  2.1 with PKCE, Protected Resource Metadata, audience-bound tokens, Client ID Metadata Documents
  preferred and Dynamic Client Registration kept only for harnesses that need it.
- Every new harness passes an owner consent page before it gets a token, and the owner picks its
  profile there. The grant and its tokens are bound to that one profile; changing it means
  approving again.
- A harness can list and call only the tools of its profile's connections; any other call is
  refused before anything is sent upstream.
- Every tool name starts with its connection's label, so tools never collide, even between two
  connections of the same upstream server. A connection's label never changes.
- The owner signs in with a passkey only; yugate registers and checks its own passkeys.
- Connection credentials are encrypted at rest with a key held as a Workers secret, write-only in
  the panel, and never sent to a harness or written to a log.
- The activity log keeps call metadata, not argument values, for 90 days.

## Glossary

One name per concept, used the same way in conversation, tickets and code.
When the code name differs from the domain term, say so here.

| Term | Meaning | Name in code |
|---|---|---|
| Owner | The one person who runs yugate and approves everything | not in code yet |
| Harness | An AI agent app that connects to yugate as an MCP client, e.g. Claude Code or Codex | not in code yet (MCP calls it a client) |
| Upstream server | A remote MCP server yugate can connect to, e.g. GitHub's or Notion's. Not configured by itself; see Connection | not in code yet |
| Connection | One configured instance of an upstream server, with its own label and credential, e.g. `github-work`. The same upstream server can have several connections | `Connection` (not in code yet) |
| Connection label | A connection's unique, unchangeable name (lowercase letters, digits, hyphens); every tool name from that connection starts with it | `Connection.label` (not in code yet) |
| Connection credential | The OAuth tokens or API key yugate holds for one connection | not in code yet |
| Profile | A named set of connections, e.g. `work` or `personal`. One connection can be in several profiles. A `default` profile always exists | `Profile` (not in code yet) |
| Grant | The owner's approval of one harness on the consent page, bound to one profile; the harness's tokens belong to it | `Grant` (not in code yet) |
| Tool policy | Allow, ask or deny, set per tool for one profile or for all profiles | not in code yet |
| Kill switch | One action that refuses every harness at once | not in code yet |
