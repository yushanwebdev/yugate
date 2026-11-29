# Spike 1: request-recording Worker

Throwaway. Answers "what do real clients send?" (design doc, Spike 1). Delete
the Worker when fixtures are extracted; that also kills every spike token.

## What it serves
- RFC 9728 metadata (path-inserted and root), RFC 8414 metadata, CIMD, `/register`, `/token`, `/revoke`
- `/authorize` + consent page (auto-picks the "test" profile after 5 s), single-use request ids
- Three MCP paths: `/mcp` (dual-era), `/mcp-modern` (2026-07-28 only), `/mcp-legacy` (2025-11-25 and earlier). No session ids anywhere.
- Tools: `echo`, `toggle_big_list` (200 × 2 KB tools), `needs_scope` (403 insufficient_scope), `header_echo` (x-mcp-header), a dotted 60-char name, `slow_progress` (SSE)
- 5-minute access tokens; every 3rd refresh per client injects a fault in rotation: drop after rotating, delay 65 s, 503
- Every request is recorded in a SQLite Durable Object. Tokens, codes, verifiers and Access JWTs are AES-GCM sealed with `SPIKE_KEY` before they are stored.

## Run locally
```
cp .dev.vars.example .dev.vars
npm install
npx wrangler dev --local --port 8788
BASE=http://localhost:8788 npm run smoke
```

## Deploy (needs your input)
1. Pick an unlisted hostname and set `routes` and `PUBLIC_ORIGIN` in `wrangler.toml`.
2. Create two Access applications: one for `/authorize*` (consent audience), owner only. Everything else stays open.
3. `wrangler secret put SPIKE_KEY` (base64 of 32 random bytes) and `EXPORT_TOKEN`.
4. Export: `curl -H "x-spike-export-token: $EXPORT_TOKEN" "$ORIGIN/_spike/export?since=0"`; summary at `/_spike/summary`; faults at `/_spike/config`.

## Known limits
- Workers cannot reset a TCP connection, so the "dropped response" fault is a bodyless 502 after rotation. Clients that retry on any network error behave the same; clients that treat 502 differently from a reset may not.
- The 65 s delay fault depends on how long the Worker request may stay open; Spike 3 covers limits.
