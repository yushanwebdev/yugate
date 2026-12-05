---
status: active # active | superseded
date: 2026-12-06
superseded_by: # ADR-NNNN, when superseded
---

# ADR-0007: Exposed tool names are `<label>__<tool>`, at most 48 characters from `A-Za-z0-9_-`

## Context

MCP allows tool names of 1 to 128 characters from `A-Za-z0-9_.-`. Harnesses add their own prefix
and then hit model-API limits: Claude Code names MCP tools `mcp__<server>__<tool>`, and Claude
Desktop validates remote MCP tool names against `^[a-zA-Z0-9_-]{1,64}$` (claude-code issue 68850,
seen 2026-12-06); Bedrock and OpenAI-style function names use the same 64-character,
no-dot pattern. Connection labels are lowercase letters, digits and single inner hyphens.

## Decision

- Exposed name = `<label>__<upstream tool name>`; labels are 1 to 16 characters and never contain
  `_`, so the first `__` always ends the label.
- Characters outside `A-Za-z0-9_-` (including `.`) become `_`. A name longer than 48 characters,
  or one that would equal another after that change, is cut and given `_` plus the first 6 hex
  characters of SHA-256 of the upstream name, deterministically.
- The mapping is stored in the tool catalog. `tools/call` looks the name up in the profile's
  catalog and never parses it.

## Why not the obvious alternative

- **`.` as separator** (`github-work.create_issue`, allowed by MCP): rejected by Claude Desktop,
  Bedrock and OpenAI-style name patterns.
- **Up to 128 characters** (the MCP limit): `mcp__yugate__` plus a long name exceeds 64 and the
  harness drops or rejects the tool.
- **Parsing the label out of the name at call time:** a sanitised or shortened name no longer
  splits back to the upstream name; a lookup cannot be fooled by a crafted name.

## Consequences

Some long upstream names appear shortened with a hash. The live observation records the longest
name each harness accepted; revisit 48 if a harness needs less. Tests: 001 step 6 name-mapping
unit tests and the conformance `tools-name-format` check.
