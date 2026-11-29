# Decisions after the spikes

These amend `design.md`. Each one names the evidence.

## DD1. The refresh window (design deviation "D1") mints a new, derivable successor on every replay
(In this repo "window" means this refresh rule; "D1" alone means the Cloudflare database.)

Evidence: Spike 1, claude.ai (fixtures `fixtures/spike1/claude-ai.jsonl`, notes in `spikes/spike1-findings.md`).
claude.ai times out a `/token` call after about 30 s and retries with the *same* old refresh token. When the
retry's response was also lost, the original rule (the previous token is accepted once) left the client holding a
spent token, and about 5 minutes later it replayed that token, the family was revoked, and the user had to sign in again.

New rule. Downstream refresh and access tokens are derived, not stored:
`mac = HMAC-SHA256(K_family, label || family_id || seq || variant || exp)` where
`K_family = HMAC-SHA256(TOKEN_KEY, "family" || family_id)` and `family_id` is 128 random bits from the CSPRNG.
Inputs are length-prefixed so the encoding is unambiguous. A token is `kind.kid.family_id.seq.variant[.exp].mac`.
The grant's Durable Object holds only `seq`, `variant`, `prev_variant`, `rotated_at` and the revocation state. No token
material, plaintext or hash, is stored (C31 holds trivially), and a token is valid only if its MAC verifies **and**
its `(seq, variant)` matches the family's current state, so a leaked `TOKEN_KEY` alone is not enough: the attacker
also needs a live `family_id` and its current counters.

Presenting refresh token `(seq, variant)` to a family whose state is `(S, V, prev_variant P, rotated_at T)`:

1. `seq == S` and `variant == V`: normal rotation. State becomes `(S+1, 0, P := V, T := now)`; the response carries
   the pair for `(S+1, 0)`.
2. `seq == S-1`, `variant == P`, and `now < T + 60 min`: **window replay** (the client did not receive the response).
   State becomes `(S, V+1, P, T)`: a *new variant* of the same successor is issued, and the variant the client
   (or a thief) may already hold is dead. The first rotation's timestamp `T` is kept, so the window does not
   extend itself.
3. Anything else (older sequence, a dead variant, wrong `P`, or the window elapsed): reuse. The family and its grant
   are revoked (C17).
4. Revoked, idle for 30 days or past 90 days: `invalid_grant`, and a replay never revives a revoked or expired family.

Why this keeps the original detection. A thief who replays token `S` after the real client rotated, or a client
who replays after a thief rotated, invalidates the other party's variant. Whoever holds the dead variant is
caught when it is next presented (rule 3). A client whose response keeps getting lost can retry `S` repeatedly
for 60 minutes and gets a fresh variant each time; only the last delivered response is live. The thief's gain is
the same as in the original rule: one pair, valid until the real client's next refresh. Access tokens carry
`(seq, variant, exp)` and are accepted if their `(seq, variant)` is current, or the previous sequence's
`P` variant until `exp`; a dead variant's access token stops working at once. Each response carries a fresh
`expires_in`.

Key rotation. Tokens carry the key id (`kid`). A retired `TOKEN_KEY` stays accepted for refresh tokens for
at least 65 minutes (the window plus 5 minutes of margin) and for access tokens for their lifetime. Tokens are
signed only with the active key.

## DD2. Consent POST: `Origin: null` is normal
The consent page sets `Referrer-Policy: no-referrer`, and the consent POST then arrives with `Origin: null` and
`Sec-Fetch-Site: same-origin` (fixture rows from iPhone Safari and desktop). The consent endpoint's Origin check
(C27) accepts the gateway's own origin; it accepts `Origin: null` **only** when `Sec-Fetch-Site: same-origin` is present;
everything else is 403. The CSRF defence stays the single-use request id, the CSRF token and the `__Host-` cookie
bound to the client_id (C5, C6, C13). A second POST for the same request id (seen 0.35 s apart) shows a plain
"already handled" page, not an error.

## DD3. Client behaviour that the endpoints must tolerate
- The claude.ai connector uses a Client ID Metadata Document (client_id
  `https://claude.ai/oauth/mcp-oauth-client-metadata`, one redirect URI, auth method `none`); it does not use DCR.
- It sends `resource` and `scope=mcp` on both `/authorize` and `/token`, and a first unauthenticated `initialize`
  that must yield a 401 with `resource_metadata`. Discovery (401, PRM, AS metadata) ran four times in the capture.
- After a 403 `insufficient_scope` the UI asks the user to reconnect, and the reconnect adds the challenge's scope
  to `mcp`. Because E6 ignores unknown scopes, **step-up can never succeed**: the second authorisation yields
  the same token. Capability differences between clients are therefore expressed as separate profiles chosen at
  consent, never as scopes.
- After authorisation it speaks 2026-07-28 directly (`server/discover`, then `tools/list`, each turn); no `initialize`.
- It does not refresh ahead of expiry. The first refresh came 807 s after sign-in with `expires_in` 300, on the next
  call after expiry, with no 401 first. It runs parallel bursts of about four requests and re-runs `server/discover`
  after refreshing.
- A 206-tool, 400 KB `tools/list` is accepted. A changed list is picked up on the next turn.
- Anthropic backends all send `User-Agent: Claude-User`. `x-anthropic-client` (`ClaudeAI`, `ClaudeCode`, `Cowork`)
  and `_meta.clientInfo` tell them apart, but both are self-asserted.

## DD4. Provisional A9 thresholds
Written before production measurements and reviewed in M6. During A1 and A4, Workers analytics must show:
- CPU time p99 at most 30 ms per `/mcp` request that does not itself wait on upstream (the wait is wall time, not CPU);
- at most 8 subrequests per `tools/call` (one DO call, one upstream call, audit writes) and at most 40 per `tools/list`
  across all bindings;
- Wasm bundle under 2 MB uncompressed;
- zero "exceeded limit" errors, panics or 5xx caused by the gateway.

## DD5. Result and list byte caps
From Spike 3 (`spikes/spike3-limits/README.md`): caps apply while streaming. Defaults: tool result 1 MB, `tools/list` page 512 KB, upstream
metadata documents 64 KB, CIMD documents 5 KB (C26).

## DD6. The unlisted hostname is public
Scanners found the unlisted Spike 1 host within hours. The gateway assumes its hostnames are public: `/`
returns a bare 404, unknown paths return the same 404, and every route's auth class is pinned by the route
inventory test (C21).
