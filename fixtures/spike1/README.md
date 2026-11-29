# Spike 1 golden fixtures

Real requests and responses recorded on 2026-11-29 by the Spike 1 recorder (now deleted), from claude.ai
(web, plus Claude Code through the same backend). One JSON object per line, in the recorder's row format
(`req_headers`, `req_body`, `resp_headers`, `resp_body`, `notes`).

- `authorization`, `code`, `refresh_token`, `code_verifier`, `access_token` and `Cf-Access-Jwt-Assertion`
  values are sealed (`enc:v1:…`) with a key that no longer exists. They are not secrets and cannot be replayed.
- Scanner noise is removed and long runs of unauthenticated 401s are collapsed.
- Use these to check that parsers accept what claude.ai really sends. Compatibility itself is judged only by A1.

Redactions applied before commit: the owner's email is `owner@example.invalid`, the Cloudflare Access audience tag is
zeros, client IP headers are `203.0.113.1` with country `XX`, and `cf-ray` is `redacted`. Rows whose bodies were
truncated by the recorder's 64 KB cap were dropped. Rows are in time order. The `cf-access-authenticated-user-email`
and `notes.access` fields exist only on `/authorize` and consent rows.
