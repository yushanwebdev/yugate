---
status: active # active | superseded
date: 2026-12-06
superseded_by: # ADR-NNNN, when superseded
---

# ADR-0011: Reconnect elicitation is built per protocol era, with 2025-era capabilities remembered per grant

## Context

When a connection's upstream credential is missing or cannot be refreshed, yugate sends the
harness a link to sign in again (001 criterion 11). The two protocol eras do this differently
(spec, read 2026-12-06): on 2026-07-28 the tool call returns an `InputRequiredResult`
(`resultType: "input_required"`) whose `inputRequests` hold a URL-mode `elicitation/create` with
no `elicitationId`, the client declares URL elicitation in each request's `_meta`, and a server
whose `requestState` affects authorization must integrity-protect it and bind it to principal,
expiry and request. On 2025-11-25 the server returns error -32042 with `data.elicitations[]`
(`mode: "url"`, `elicitationId`, `url`, `message`), and the client declares URL elicitation once
at `initialize`. 2025-06-18 has no URL mode. `@modelcontextprotocol/server` 2.4.0 builds the
2026 form with `inputRequired.elicitUrl(...)`, rethrows a thrown -32042 unchanged on 2025-era
requests, and in stateless legacy serving keeps no `initialize` capabilities ("Per-request
instances that never saw an initialize (stateless legacy) hold nothing, so gates refuse there").

## Decision

- yugate records the protocol version and the declared `elicitation.url` capability at every
  2025-era `initialize`, in `client_caps` keyed by grant ID, overwritten at each `initialize` and
  deleted with the grant. Unknown means not declared.
- 2026-07-28 with URL elicitation in `_meta`: return `inputRequired({ inputRequests: { reconnect:
  inputRequired.elicitUrl({ message, url }) }, requestState })`, with `requestState` sealed by
  AES-GCM under a key held in the object and carrying grant ID, connection ID, a digest of the tool
  name and arguments, and a 10-minute expiry.
- 2025-11-25 with URL elicitation remembered: throw `UrlElicitationRequiredError` with one URL
  elicitation.
- Everything else, including all 2025-06-18 clients: an error naming the connection and the
  command `yugate connection signin <label>`.
- The link carries a single-use, 10-minute ticket bound to connection, grant and connection
  generation; it opens a page that shows the label and upstream URL and requires a passkey before
  the upstream sign-in starts. A harness never gets a link for a connection outside its profile.

## Why not the obvious alternative

- **Returning `inputRequired` on both eras and relying on the SDK's legacy shim:** the shim
  checks `initialize` capabilities that stateless serving does not have, so it refuses.
- **Assuming every 2025-11-25 client supports URL elicitation:** sends a mode the client did not
  declare, which the spec forbids.
- **An unsigned `requestState` or a reusable link:** lets a modified or replayed retry, or a link
  for one connection, install credentials for another.

## Consequences

`client_caps` can be stale if one grant's tokens are shared by two client builds with different
capabilities; the next `initialize` corrects it. Tests (001 step 9): the era matrix with and
without the capability, a foreign-profile call getting no link, reused and retargeted tickets, a
modified `requestState`.
