---
status: active # active | superseded
date: 2026-12-06
superseded_by: # ADR-NNNN, when superseded
---

# ADR-0007: Exposed tool names are `<label>__<tool>`, at most 48 characters from `A-Za-z0-9_-`, stored and never remapped

## Context

MCP allows tool names of 1 to 128 characters from `A-Za-z0-9_.-`. Harnesses add their own prefix
and then hit model-API limits: Claude Code names MCP tools `mcp__<server>__<tool>`, and Claude
Desktop validates remote MCP tool names against `^[a-zA-Z0-9_-]{1,64}$` (claude-code issue 68850,
seen 2026-12-06); Bedrock and OpenAI-style function names use the same 64-character,
no-dot pattern. Connection labels are lowercase letters, digits and single inner hyphens. The
2026-12-06 red team noted that a six-hex hash suffix can collide and that recomputing names when
an upstream reorders its tools must never silently point an exposed name at another tool.

## Decision

- Exposed name = `<label>__<upstream tool name>`; labels are 1 to 16 characters and never contain
  `_`, so the first `__` always ends the label.
- Characters outside `A-Za-z0-9_-` (including `.`) become `_`. A name longer than 48 characters,
  or one that would equal another of the same connection after that change, is cut and given `_`
  plus hex of SHA-256 of the upstream name: 6 characters, lengthened to 8 and then 10 until unique
  within the connection.
- The mapping is stored in the tool catalog, keyed by upstream name, and is sticky: once given, an
  exposed name stays with its upstream tool for as long as that tool exists, whatever order or
  other tools the upstream returns. `tools/call` looks the name up in the profile's catalog and
  never parses it.
- Descriptions are forwarded as `[<label>] ` plus the upstream description with invisible and
  bidirectional-control characters removed, cut at 4 KB, so the owner and the model can see which
  connection a tool comes from.

## Why not the obvious alternative

- **`.` as separator** (`github-work.create_issue`, allowed by MCP): rejected by Claude Desktop,
  Bedrock and OpenAI-style name patterns.
- **Up to 128 characters** (the MCP limit): `mcp__yugate__` plus a long name exceeds 64 and the
  harness drops or rejects the tool.
- **Parsing the label out of the name at call time:** a sanitised or shortened name no longer
  splits back to the upstream name; a lookup cannot be fooled by a crafted name.
- **Recomputing names on every catalog fetch:** a collision resolved in a different order could
  give a harness's existing name to another tool.

## Consequences

Some long upstream names appear shortened with a hash. The live observation records the longest
name each harness accepted; revisit 48 if a harness needs less. Tests: 001 step 7 name-mapping
tests (48 characters, `.`, a collision needing 8 hex, reordering keeps names) and the conformance
`tools-name-format` check.
