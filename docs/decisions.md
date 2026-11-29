# Decisions after the spikes

These amend `design.md`. Each one names the evidence.

## DD1. D1 (one-step refresh window) becomes deterministic replay of the same successor
Evidence: Spike 1, claude.ai (fixtures `fixtures/spike1/claude-ai.jsonl`, notes in `spikes/spike1-findings.md`).
claude.ai times out a `/token` call after about 30 s and retries with the *same* old refresh token. When the
retry's response was lost as well, the client was left holding a token whose window was spent and needed a full
re-login about 5 minutes later. The original D1 mints a *new* pair on every window use, so a lost response
cannot be recovered.

New rule. Refresh and access tokens are derived, not random: `token = base64url(HMAC-SHA256(TOKEN_KEY, label || family_id || seq))`
with a label per token kind and a monotonic `seq`. Only SHA-256 hashes are stored (C31 unchanged), and nothing is
stored in plaintext. Because the gateway can recompute the successor, replaying the previous refresh token
returns **the identical successor pair**, as long as:

1. the presented token is the immediately previous one (`seq == current - 1`),
2. its successor has never been presented, and
3. no more than 60 minutes have passed since the rotation.

If the successor is presented first, the previous token is dead and presenting it again revokes the family and the
grant (C17). A thief who replays the previous token receives the same pair the real client lost, so the first of
the two to present the successor wins and the other is caught: the real client's next refresh with its dead
token revokes the family. Security equals D1; robustness to lost responses is better.
`TOKEN_KEY` is a secret binding with versioned rotation like the KEKs (C30). Rotating it only affects tokens
that are still in a window, so a rotation drains in 60 minutes.

## DD2. Consent POST: `Origin: null` is normal
claude.ai's embedded browser sent the consent POST with `Origin: null`. The consent endpoint must not treat a
`null` Origin as a failure. Its CSRF defence is the single-use request id, the CSRF token and the `__Host-`
cookie bound to the client_id (C5, C6, C13). For `/authorize/consent` the Origin check (C27) accepts the
gateway's own origin and `null`, and rejects any other origin. A second POST for the same request id (seen
0.35 s apart) shows a plain "already handled" page, not an error.

## DD3. Client behaviour that the endpoints must tolerate
- claude.ai uses a Client ID Metadata Document (client_id `https://claude.ai/oauth/mcp-oauth-client-metadata`,
  one redirect URI, auth method `none`); it does not use DCR.
- It sends `resource` and `scope=mcp` on both `/authorize` and `/token`, and a first unauthenticated `initialize`
  that must yield a 401 with `resource_metadata`.
- After a 403 `insufficient_scope` it re-authorises with the scope from the challenge added to `mcp`. Step-up
  therefore reaches `/authorize` with scopes the metadata does not list; unknown scopes are ignored (E6).
- After authorisation it speaks 2026-07-28 directly (`server/discover`, then `tools/list`, each turn); no `initialize`.
- It refreshes before expiry and again after a fresh handshake, in parallel bursts of about four requests.
- A 206-tool, 400 KB `tools/list` is accepted. A changed list is picked up on the next turn.
- Anthropic backends all send `User-Agent: Claude-User`; only `_meta.clientInfo` tells clients apart.

## DD4. Provisional A9 thresholds
Written before production measurements and reviewed in M6. During A1 and A4, Workers analytics must show:
- CPU time p99 at most 30 ms per `/mcp` request that does not itself wait on upstream (the wait is wall time, not CPU);
- at most 8 subrequests per `tools/call` (one DO call, one upstream call, audit writes) and at most 40 per `tools/list`
  across all bindings;
- Wasm bundle under 2 MB uncompressed;
- zero "exceeded limit" errors, panics or 5xx caused by the gateway.

## DD5. Result and list byte caps
From Spike 3: caps apply while streaming. Defaults: tool result 1 MB, `tools/list` page 512 KB, upstream
metadata documents 64 KB, CIMD documents 5 KB (C26).

## DD6. The unlisted hostname is public
Scanners found the unlisted Spike 1 host within hours. The gateway assumes its hostnames are public: `/`
returns a bare 404, unknown paths return the same 404, and every route's auth class is pinned by the route
inventory test (C21).
