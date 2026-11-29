# Spike 1 findings (first capture, claude.ai only)

Source: `spike1-data/export.json` (129 recordings, tokens and codes sealed). Recorder at `rec-54fe0823b2.yushanweb.dev`.

## What was captured
Only one client has connected so far: the Claude connector (claude.ai web, plus Claude Code sessions that reach the server through the same Anthropic backend). Nothing yet from Claude Desktop, ChatGPT, Cursor, VS Code or any other client. Refresh rotation, the D1 window, step-up, SSE progress, the 200-tool list, `x-mcp-header` and the dotted tool name are all untested in the wild (only `echo` was called).

## Findings that change the gateway design
1. **claude.ai uses Client ID Metadata Documents, not DCR.** `client_id=https://claude.ai/oauth/mcp-oauth-client-metadata`, a 342-byte JSON document with one redirect URI (`https://claude.ai/api/mcp/auth_callback`), `token_endpoint_auth_method: none`, grant types `authorization_code`, `refresh_token` and `urn:ietf:params:oauth:grant-type:jwt-bearer`. The CIMD fetch path (size cap, no redirects, `client_id` match check) worked. The allowlist can key on this client_id.
2. **Discovery order.** An unauthenticated `initialize` (protocol 2025-11-25, from `python-httpx`) gets a 401. The client then fetches the path-inserted PRM (`/.well-known/oauth-protected-resource/mcp`) and `/.well-known/oauth-authorization-server`. It did this twice, so the 401 challenge and both documents must stay cheap and idempotent. No `WWW-Authenticate`-only discovery was observed to be needed here, but keep the `resource_metadata` pointer.
3. **`Origin: null` on the consent POST.** The consent form submit from iPhone Safari (embedded browser flow) arrived with `origin: null`. The real consent endpoint must not reject `Origin: null` outright. CSRF defence has to rest on the single-use request id plus the session cookie, with Origin treated as advisory when it is `null`.
4. **`resource` is sent on both `/authorize` and `/token`**, equal to the `/mcp` URL, with `scope=mcp`. S256 PKCE and `state` are always present. The token request is a public client (no secret, no Basic auth).
5. **After auth the client speaks the 2026-07-28 modern protocol directly.** It sends `server/discover` then `tools/list` (no `initialize`, no session id, no GET stream), with `MCP-Protocol-Version: 2026-07-28`, `Mcp-Method`, `Mcp-Name` on `tools/call`, and `_meta` carrying protocolVersion, clientInfo and clientCapabilities. Header/body agreement checks passed for every call. The dual-era dispatch (legacy path only when no `_meta` version) behaved correctly.
6. **Client identities seen in `_meta.clientInfo`:** `Anthropic/ClaudeAI`, `Anthropic/Toolbox`, and `claude-code` 2.1.332. All arrive with `User-Agent: Claude-User` from Anthropic's backend, so egress IPs and User-Agent cannot tell clients apart; `clientInfo` can, but it is self-asserted.
7. **The unlisted hostname is not secret.** About 110 requests from scanners and crawlers (ForestEngine, RecordedFuture, generic Go and browser agents, probes for `.env`, `.git/HEAD`, `CLAUDE.md`, `AGENTS.md`) hit `/` within hours, almost certainly via certificate-transparency logs. They only got 404s, and `/authorize` stayed behind Access. The real gateway must assume its hostname is public from day one, and the 404 path and rate limiting matter.

## Still to collect
Refresh behaviour (needs a 5-minute wait, then a tool call; fault injection fires on every 3rd refresh), `needs_scope` step-up, `slow_progress` with SSE, `toggle_big_list`, `header_echo`, the dotted tool name, plus Claude Desktop and any other clients you use.

## Second capture: tool behaviour and refresh faults (claude.ai backend)
Data: `spike1-data/export-since-129.json` and `export-since-140.json`.

- **Proactive refresh.** claude.ai refreshed the token before the next call (about 13 minutes after sign-in, long after the 300 s expiry) without first getting a 401. Right after the refresh it re-ran `server/discover`.
- **`x-mcp-header`.** `Mcp-Param-Region` was sent correctly.
- **Step-up (403 `insufficient_scope`).** The UI says the connector "requires additional permissions" and must be reconnected from connector settings. No automatic `/authorize` followed. Step-up is manual.
- **Dotted 60-character name.** Called fine, `Mcp-Name` kept the dots. Claude Code shows it with underscores.
- **SSE.** A 30 s call with 10 progress events completed (11 events) and the result reached the caller.
- **Tool list change.** After `toggle_big_list`, the existing session did not re-fetch `tools/list` (no new request recorded). A changed list reaches the client only on a new session or chat.

### Refresh under faults (fault on every refresh: delay 65 s, then 503, then dropped response)
Timeline from the server's view (ms-resolution timestamps, all within about 65 s):
1. Refresh A started with the old refresh token and the server delayed its response by 65 s (the server did rotate it).
2. About 30 s later, with A still unanswered, the client sent a **burst of 4 parallel `/mcp` calls with the expired access token**, then a **second refresh with the same old refresh token** (B, answered 503). So the client times out a `/token` call in roughly 30 s and does not wait for the in-flight one.
3. After the 503 the client **restarted discovery** (PRM and AS metadata fetches), then tried 4 more `/mcp` calls.
4. A third refresh (C) with the same old token about 7 s later hit the one-step window (D1) and was rotated again, but the response was dropped (502). The client never received that token.
5. After that the client sent **no more `/token` requests for at least 3 minutes**. It kept retrying `/mcp` in bursts of 4 (about 10 s, 15 s, 30 s and 100 s apart) with the stale access token and got 401 every time.

What this means for the design:
- Clients retry a refresh with the **same refresh token** after a timeout or 5xx. The D1 one-step window is needed, and it worked: C was accepted while A's successor had never been presented.
- The window is **single use** and one lost response can still strand the client. Here the client held only a token that had already used up its window. A client in that state will either replay it (and the family is revoked) or give up and need a full re-login. Consider a wider window or idempotent replay of the same successor, instead of minting a new token each time.
- **Concurrent refreshes from one grant are normal** (parallel `/mcp` calls each trigger recovery). The refresh path must be safe under races, and a Durable Object per grant gives that.
- Keep refresh responses fast. A 30 s timeout on the client side means slow upstream work must never sit in the refresh path.
- The fault injection is now **off** (`faults_enabled=false`).

## Third capture: re-login, big list, step-up (data: `spike1-data/export-since-186.json`)
- **Stranded client confirmed.** About 5 minutes after the dropped refresh response, claude.ai retried with the old refresh token (seq 2). The server saw a replay (`replay_revoked`, 400) and the UI then asked for a full sign-in. One lost refresh response costs a re-login with the current rule.
- **Reconnect remembers the step-up scope.** The reconnect's `/authorize` asked for `scope=mcp mcp:extra`, taken from the earlier `insufficient_scope` challenge, even though the PRM only lists `mcp`. A later `needs_scope` call returned 403 again (the recorder always does) and a second re-auth followed, again with `mcp mcp:extra`. So step-up does end in a re-authorisation, but through the connector's reconnect prompt, never silently.
- **Double consent POST.** The consent form was submitted twice 0.35 s apart (302, then 400 "already used"). Harmless, because the single-use request id held, but the real consent page must show a clean result for the second submit instead of an error page.
- **200-tool list (206 tools, about 400 KB) worked.** `tools/list` returned 206 tools and the client accepted it. The change became visible only on the next turn: each turn starts with `server/discover` then `tools/list`, so list changes show up on the next turn within the same chat, not in the middle of one.
- **SSE.** An 8-step call took 32 s, the stream completed with 9 events, and the model got the final text. Progress text did not reach the model. Whether the UI shows a progress indicator has to be checked on screen.
- **Per-grant state.** The big-list flag lives on the grant, so each re-login reset it to off.
