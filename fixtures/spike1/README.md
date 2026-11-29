# Spike 1 golden fixtures

Real requests and responses recorded on 2026-11-29 by the Spike 1 recorder (now deleted), from claude.ai
(web, plus Claude Code through the same backend). One JSON object per line, in the recorder's row format
(`req_headers`, `req_body`, `resp_headers`, `resp_body`, `notes`).

- `authorization`, `code`, `refresh_token`, `code_verifier`, `access_token` and `Cf-Access-Jwt-Assertion`
  values are sealed (`enc:v1:…`) with a key that no longer exists. They are not secrets and cannot be replayed.
- Scanner noise is removed and long runs of unauthenticated 401s are collapsed.
- Use these to check that parsers accept what claude.ai really sends. Compatibility itself is judged only by A1.
