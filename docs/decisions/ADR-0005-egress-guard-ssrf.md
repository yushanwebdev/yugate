---
status: active # active | superseded
date: 2026-12-06
superseded_by: # ADR-NNNN, when superseded
---

# ADR-0005: Every outbound request goes through one egress guard, and no credential follows a redirect

## Context

yugate fetches URLs that others choose: upstream server URLs, upstream metadata documents found
through them, Client ID Metadata Documents named by harnesses, token endpoints, and every redirect
along the way. Workers code has no DNS API and cannot connect to an IP it has checked. Whether
Workers `fetch` refuses private addresses at connection time is not documented (two community
questions, November and December 2026, are unanswered); `global_fetch_strictly_public` is
documented only as routing requests "as if they were made on the public Internet". Two libraries
fetch on their own: `@cloudflare/workers-oauth-provider` 1.4.0 fetches CIMD documents with the
global `fetch` and default redirect following, and the MCP SDK client's OAuth helpers fetch
metadata. Replacing `globalThis.fetch` at module load intercepts every such call (prototype,
2026-12-06); under local `workerd` loopback addresses are reachable.

The 2026-12-06 red teams showed that checking only where a redirect goes is not enough: a public
upstream or token endpoint can redirect to another public host, and a followed 307/308 carries the
`Authorization` header or a token request body (client secret, refresh token, code, verifier).
They also showed missing IPv6 ranges, unbounded bodies, unchecked DoH failures and a flat 10 s
timeout that breaks long tool calls.

## Decision

- At module load, yugate replaces `globalThis.fetch` with the guard and keeps the original only
  for one fixed DNS-over-HTTPS URL. Nothing imports `cloudflare:sockets`.
- Two policies. **Anonymous** (CIMD, Protected Resource Metadata, authorization server metadata):
  GET only, no `Authorization`, `Cookie` or other credential header, redirects followed by the
  guard up to 3 with every hop checked and headers rebuilt. **Credentialed** (MCP calls and token
  requests, passed explicitly as the SDK transport's `fetch`): `redirect: 'manual'`, any 3xx is an
  error, and the destination must equal the connection's recorded origin or validated token
  endpoint. The global replacement refuses any request with credential headers or a non-GET
  method that did not come through the credentialed path.
- Every hop: `https:`, port 443, no userinfo; hostname lower-cased, one trailing dot removed and
  IDNA-normalised by the URL parser; not an IP literal, not single-label, not `localhost` or under
  `.localhost`, `.local`, `.internal`, `.arpa`, not yugate's own host. A and AAAA by DoH
  (`https://cloudflare-dns.com/dns-query`, `redirect: 'manual'` with any answer but 200 refused,
  since workerd has no `redirect: 'error'`; 3 s), refusing on a non-zero status, a truncated answer, no answers, or a CNAME chain name that fails the name rules; every
  address must be public: IPv4 outside the RFC 6890 special-purpose ranges, IPv6 inside `2000::/3`
  minus `2001::/23`, `2001:db8::/32`, `2002::/16` and `3fff::/20`, with embedded IPv4 checked in
  IPv4-mapped, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 and Teredo forms. Answers are cached
  in a 512-name LRU for min(TTL, 300 s); errors and TTL 0 are not cached.
- Bodies are read through a streaming byte cap in the guard (64 KB for metadata, DoH and token
  responses, 2 MB per `tools/list` page, 4 MB per tool result, 24 MB buffered across the object).
  Timeouts by class: 10 s for discovery and token requests; tool calls 10 s to first byte, 60 s
  idle, 300 s total.
- A second resolver backend on `node:dns` sits behind the same interface, used only if the
  deployed probe (001 step 11) shows DoH `fetch` failing from a deployed Worker.
- Local runs: exact `https://*.test` fixture origins are mapped to loopback ports, and a fixture
  DoH URL is used, only when yugate's issuer is a loopback URL; with a non-loopback issuer and the
  mapping set, yugate answers 500 to every request. Production rules (HTTPS, port 443) are what
  the tests exercise.

## Why not the obvious alternative

- **Checks at each call site:** misses the two libraries' own fetches and their redirects.
- **Following redirects for every request with the same checks** (this ADR's first version): a
  credential then reaches any public host an upstream names.
- **Relying on Cloudflare's network or `global_fetch_strictly_public`:** undocumented for private
  ranges, and not true for local `workerd`.
- **Resolving and then fetching the IP with global `fetch`:** not possible (TLS and `Host` need
  the hostname). A pinned-address transport on `cloudflare:sockets` is possible but was not chosen: the owner decided 001 O2 as option A (2026-12-06), because the pinned transport would mean yugate's own HTTP and SSE client.

## Consequences

Residual risk: the DoH answer and the runtime's own lookup can differ (DNS rebinding between check
and connect); 001 step 11's probe records what Cloudflare's egress can actually reach. The owner decided O2 as
option A (2026-12-06): 001 criterion 10 states the guarantee for the address yugate's own DoH
lookup resolves, so this ADR stands. A pinned-address transport would supersede it. Upstream servers on ports other than 443 are
not supported. Each new host costs one or two DoH subrequests (counts against Free's 50 per
request). Tests: the 001 step 2 table of at least 60 cases, the two-origin redirect cases, the
byte-cap case, and the attack suite cases in criterion 10.
