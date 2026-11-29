# Decisions after the spikes

These amend `design.md`. Each one names the evidence.

## DD1. The refresh window (design deviation "D1") mints a new, derivable successor on every replay
(In this repo "window" means this refresh rule; "D1" alone means the Cloudflare database.)

Evidence: Spike 1, claude.ai (fixtures `fixtures/spike1/claude-ai.jsonl`, notes in `spikes/spike1-findings.md`).
claude.ai times out a `/token` call after about 30 s and retries with the *same* old refresh token. When the
retry's response was also lost, the original rule (the previous token is accepted once) left the client holding a
spent token, and about 5 minutes later it replayed that token, the family was revoked, and the user had to sign in again.

New rule. Downstream refresh and access tokens are derived, not stored:
`mac = HMAC-SHA256(K_family, lp(label) || lp(kid) || lp(family_id) || lp(seq) || lp(variant) || lp(exp))` where
`label` is the token kind, `K_family = HMAC-SHA256(TOKEN_KEY[kid], "yugate/family/v1" || family_id)` and
`family_id` is 128 random bits from the CSPRNG; `lp` is a 4-byte length prefix, so the encoding is unambiguous.
A token is `kind.kid.family_id.seq.variant.exp.mac` with seven parts always; `exp` is `0` for a refresh token.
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

Key rotation. Tokens carry the key id (`kid`) and are signed only with the active key. A retired `TOKEN_KEY` must
stay listed (verify-only) for as long as tokens signed with it can still be presented: access tokens for one hour,
refresh tokens until the grant's idle or absolute expiry (30 or 90 days). A refresh with an old-key token returns
tokens signed with the active key, so a grant migrates by being used. Dropping a key early signs out exactly the
grants that have not refreshed since the rotation. The rotation drill (M6) checks this.

Accepted risk. Parallel refreshes of one token (seen in the claude.ai capture: bursts of four `/mcp` calls, each
triggering recovery) produce one rotation and several window replays, each with its own variant, and only the last
variant stays live. A client that keeps an earlier response and later presents it is revoked and signs in again.
The capture shows claude.ai using the response it receives last, and the alternative (one shared successor) was
rejected in review because a thief and the client would then hold the same live token.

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

## DD7. Upstream credentials are sealed with RustCrypto AES-GCM, keys in one secret
The design (lines 66 and 140) put AES-GCM behind Web Crypto and the keys in `KEK_V3`, `KEK_V4` and `ACTIVE_KEK` bindings.
The implementation seals with the RustCrypto `aes-gcm` crate compiled into the Worker and reads one `UPSTREAM_KEYS` secret,
`{"active":"k1","keys":{"k1":"<32 bytes>"}}`. Reasons: the core's `Aead` trait is synchronous and keeps the format code
testable without a runtime, and Web Crypto is async-only; the cost is software AES in Wasm on credentials of a few hundred
bytes, a handful of operations per call. One secret holds old and new keys, which is what rotation needs.
Rotation (C30): add `k2`, make it active, deploy. Tokens are re-sealed under the active key at each refresh. The client
registration is re-sealed with the tokens by a daily sweep (`admin::reseal_all`, M6) that logs what is still under an old
key, so an old key can be dropped once a run reports nothing pending. `upstream_creds` has the rotation drill and a two-key test.

## DD8. M4 known gaps, deliberately deferred
- *(Resolved in M6: a daily cron suspends a drifted connection. Re-pinning still means re-creating it.)* Pin drift was not
  checked at runtime. The pin is immutable and the token goes only to the pinned origin (checked on every call).
- Re-authorizing or deleting a connection does not revoke the old upstream refresh token (T24).
- A crash between a refresh POST and its sealed write leaves a rotated-away refresh token; the next attempt gets
  `invalid_grant` and the connection needs authorization again. Waiters give up after 6 s, so calls on that connection fail
  for up to the 30 s lease.
- *(Resolved in M6: `invalid_client` now needs authorization, like `invalid_grant`.)* Other token-endpoint refusals still
  surface as "unavailable".
- A 401 forces one token refresh even when the call is not repeated; an upstream that answers 401 to everything costs one
  token-endpoint POST per call, bounded by the per-grant rate limit.
- A `flag_reauth` that lands just after a re-authorization stored fresh tokens can mark the connection `unauthorized`; the
  owner authorizes again.

## DD9. M6 hardening decisions
- **Rate limits are per address, and that is modest isolation.** claude.ai connects from shared egress addresses, so another user of the same connector can use up the per-address `/register` and `/token` budget for that address, and a distributed flood can fill the global `/register` ceiling for an hour. Accepted for a personal gateway: the cost is a delayed "add connector" or a retry, never access. IPv6 is keyed on the /64. `/token`, `/revoke` and `/authorize` have no global ceiling on purpose (a hot shared counter would make legitimate bursts contend), so the bound on a spread flood is D1 write cost per distinct address, cleaned daily.
- **Pin drift needs two sightings.** One bad answer (a CDN error page, a fallback discovery URL serving a different document) must not take a working connection out of service, because recovery today means delete and re-add. A re-pin action that keeps bindings is the right fix and is not built; C39's "until you re-approve" is therefore "until you re-create it".
- **`invalid_client` is treated like `invalid_grant`** (needs authorization). Some servers also use it for a bad secret or a skewed client assertion; that is a configuration problem the owner sees as "needs authorization" and fixes by re-authorizing (DCR) or re-creating (static).
- **Deactivating a profile version ends its grants for good.** The next refresh revokes the grant (`ProfileDeleted`), so re-activating the version does not revive it and clients consent again. Deactivation is a kill switch. `/mcp` refuses an inactive version immediately, before any refresh happens.
- **Purge scope.** Codes and consent requests live for a day after use, which is also how long replay detection on a used code lasts; after that a replayed (long expired) code gets a plain `invalid_grant`.
- **Legacy `/mcp` checks `MCP-Protocol-Version` and `Mcp-Method`** when present. `Mcp-Name` and `Mcp-Param-*` are modern-era headers and are checked only there; policy reads the body in both eras.
