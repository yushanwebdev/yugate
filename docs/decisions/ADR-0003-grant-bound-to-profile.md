---
status: active # active | superseded
date: 2026-12-06
superseded_by: # ADR-NNNN, when superseded
---

# ADR-0003: A grant is bound to one profile chosen only on the consent page

## Context

The owner decided (001, gate 1) that a harness picks its profile on the consent page, that its
grant and tokens are bound to it, and that changing it means re-approval. OAuth clients control
their authorization request, including `scope` and any extra parameter, so anything they send is
attacker input.

## Decision

- The profile is chosen only by the owner on the consent page. Nothing in the authorization
  request preselects or names a profile; the scope granted is always exactly `mcp`.
- The profile ID is stored in the grant's encrypted props and in a `grant_meta` row written in the
  same request. On every MCP request both must exist and agree; otherwise 401.
- Refresh keeps the profile; no token or refresh request can change it. Changing profile is
  revoke and approve again (the library's `revokeExistingGrants` replaces the old grant).
- Every tool call is resolved by looking its exposed name up in the catalog of the grant's
  profile; a name outside it is refused before any upstream request.

## Why not the obvious alternative

- **Profile as an OAuth scope** (`profile:work`): the client would choose its own reach, and a
  consent page showing a client-chosen scope invites the owner to approve the wrong one.
- **Profile per URL** (`/p/work/mcp`): rejected by the owner (one URL) and lets any harness that
  learns a URL ask for that profile.
- **Trusting only the props or only `grant_meta`:** two records that must agree make a bug or a
  tampered row fail closed.

## Consequences

002 shows each harness's profile from `grant_meta`; deleting a profile must revoke its grants in
the same transaction. Tests: criterion 10 (profile in `scope` or other parameters, refresh asking
for another profile, call to another profile's tool by exact name).
