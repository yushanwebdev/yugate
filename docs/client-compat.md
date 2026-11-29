# Client compatibility (Spike 1)

Observed 2026-11-29 on the Spike 1 recorder. All traffic came from Anthropic's backend (`User-Agent: Claude-User`).
The `x-anthropic-client` header and `_meta.clientInfo` split it into three sources:

- **claude.ai connector** (`x-anthropic-client: ClaudeAI`, `Anthropic/ClaudeAI` and `Anthropic/Toolbox`): the OAuth flow,
  `server/discover` and `tools/list`.
- **Claude Code** (`ClaudeCode`) and **Cowork** (`Cowork`), both with `clientInfo` `claude-code`: every `tools/call`.
  These ran in the owner's chats and share the connector's grant.

Pass means the recorder saw the behaviour, not that the UI looked right.

| Check | claude.ai connector | Claude Code and Cowork |
|---|---|---|
| Discovery: 401, then path-inserted PRM, then AS metadata | pass | shares the grant |
| Registration | CIMD (no DCR) | n/a |
| `/authorize` with `resource`, `scope=mcp`, S256, `state` | pass | n/a |
| Consent in an embedded browser | pass (`Origin: null`, double POST seen) | n/a |
| `/token` authorization_code, public client | pass | n/a |
| 2026-07-28 `server/discover`, `tools/list` | pass | pass |
| `tools/call` with `Mcp-Method`, `Mcp-Name`, `Mcp-Param-*` | not exercised | pass |
| Refresh, no 401 first, one call after expiry | pass | pass |
| Refresh after timeout, 5xx, dropped response | retries with the same token; stranded when the window is spent | same grant |
| `insufficient_scope` | UI asks to reconnect; reconnect adds the scope | pass (same behaviour) |
| SSE progress (32 s call, 9 events) | not exercised | result delivered; progress UI not checked |
| 206 tools / 400 KB list | accepted; visible next turn | accepted |
| Dotted 60-char tool name | not exercised | called with dots intact; shown with underscores |

Not tested, by decision (2026-11-29): Claude Desktop, ChatGPT, Codex, Gemini CLI, Cursor. They are covered by A1
in M6 if the owner wants them.
