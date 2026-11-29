# Spike 2: what Google's and Notion's MCP servers return

`capture.mjs` records an upstream's discovery surface and, with a throwaway
token, its tool list in both protocol eras. Results (JSON) go in `out/`, which
is git-ignored until reviewed; tokens are never written.

```
node capture.mjs https://mcp.notion.com/mcp
node capture.mjs https://gmailmcp.googleapis.com/mcp/v1self --token "$TOKEN"   # throwaway account only
```

Questions the output answers: era per endpoint, PRM and AS metadata (iss support, PKCE, DCR/CIMD),
tool names and charset, schema sizes, annotations, `x-mcp-header` use, pagination, `ttlMs`/`cacheScope`.
Still manual: refresh-token rotation and reuse behaviour, audience enforcement, access-token lifetime,
read-only scope availability, and the two-Google-account client test. Those need real accounts, so
they wait for you.
