---
status: active # active | superseded
date: 2026-12-06
superseded_by: # ADR-NNNN, when superseded
---

# ADR-0005: Every outbound request goes through one egress guard

## Context

yugate fetches URLs that others choose: upstream server URLs, upstream metadata documents found
through them, Client ID Metadata Documents named by harnesses, and every redirect along the way.
Workers code has no DNS API and cannot connect to an IP it has checked. Whether Workers `fetch`
refuses private addresses is not documented; `global_fetch_strictly_public` is documented only as
routing requests "as if they were made on the public Internet". Two libraries fetch on their own:
`@cloudflare/workers-oauth-provider` 1.4.0 fetches CIMD documents with the global `fetch` and
default redirect following, and the MCP SDK client's OAuth helpers fetch metadata. A prototype on
2026-12-06 showed that replacing `globalThis.fetch` at module load in a Worker intercepts every
such call, and that under local `workerd` loopback addresses are reachable.

## Decision

- At module load, yugate replaces `globalThis.fetch` with the guard and keeps the original only
  for one fixed DNS-over-HTTPS URL. Nothing imports `cloudflare:sockets`.
- For every hop the guard requires `https:`, no userinfo, a hostname that is not an IP literal, not
  single-label, not `localhost` or under `.localhost`, `.local`, `.internal`, `.arpa`, and not
  yugate's own host; it resolves A and AAAA by DoH (`https://cloudflare-dns.com/dns-query`,
  answers cached for min(TTL, 300 s)) and refuses if any answer is in an RFC 6890 special-purpose
  range, checking IPv4 embedded in IPv4-mapped, NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`)
  addresses. Redirects are followed by the guard itself, at most 3, each hop checked the same way.
  Requests time out after 10 s and response bodies are size-capped by the caller.
- Local runs: an allowlist of exact fixture origins and a fixture DoH URL are honoured only when
  yugate's issuer is a loopback URL; with a non-loopback issuer and the allowlist set, yugate
  answers 500 to every request.

## Why not the obvious alternative

- **Checks at each call site:** misses the two libraries' own fetches and their redirects.
- **Relying on Cloudflare's network or `global_fetch_strictly_public`:** undocumented for private
  ranges, and not true for local `workerd`.
- **Resolving and then fetching the IP:** not possible from Workers code (TLS and `Host` need the
  hostname).

## Consequences

Residual risk: the DoH answer and the runtime's own lookup can differ (DNS rebinding between check
and connect). Its reach is limited because Worker egress leaves Cloudflare's network, not the
owner's LAN. Each new host costs one or two DoH subrequests (counts against Free's 50 per
request). Tests: the 001 step 2 URL table and the attack suite cases in criterion 10.
