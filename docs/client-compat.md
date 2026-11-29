# Client compatibility (Spike 1)

Observed 2026-11-29. Pass means the recorder saw the behaviour, not that the UI looked right.

| Check | claude.ai (web) | Claude Code via claude.ai backend |
|---|---|---|
| Discovery: 401 then PRM (path-inserted) then AS metadata | pass | n/a (shares the grant) |
| Registration | CIMD (no DCR) | n/a |
| `/authorize` with `resource`, `scope=mcp`, S256, `state` | pass | n/a |
| Consent in an embedded browser | pass (`Origin: null`, double POST seen) | n/a |
| `/token` authorization_code, public client | pass | n/a |
| 2026-07-28 `server/discover`, `tools/list`, `tools/call` | pass | pass |
| `Mcp-Method`, `Mcp-Name`, `Mcp-Param-*` headers | pass | pass |
| Proactive refresh before expiry | pass | pass |
| Refresh after timeout, 5xx, dropped response | retries with the same token; stranded when the window is spent | same |
| `insufficient_scope` step-up | UI asks to reconnect; reconnect carries the scope | same |
| SSE progress (32 s call, 9 events) | result delivered; progress UI not checked | result delivered |
| 206 tools / 400 KB list | accepted; visible next turn | accepted |
| Dotted 60-char tool name | called with dots intact | shown with underscores |

Not tested, by decision (2026-11-29): Claude Desktop, ChatGPT, Codex, Gemini CLI, Cursor. They are covered by A1
in M6 if the owner wants them.
