---
status: active # active | superseded
date: 2026-12-06
superseded_by: # ADR-NNNN, when superseded
---

# ADR-0013: yugate logs only allowlisted fields; library console output and Workers invocation logs are off

## Context

yugate must never write a credential, token, code or session to a log (product constraint;
001 criterion 9 and the secret scan). The 2026-12-06 red teams showed three paths around yugate's
own logger: `@cloudflare/workers-oauth-provider` 1.4.0 writes with `console.warn` (CIMD failures
with the client ID and error message; its default `onError` with error descriptions); an uncaught
exception carrying an upstream body or headers reaches Workers Logs verbatim; and Workers
invocation logs record request URLs, which for upstream callbacks contain `code` and `state`.
Cloudflare documents `observability.logs.invocation_logs: false` to turn invocation logs off.

## Decision

- At module load, yugate replaces `console.log`, `console.info`, `console.warn` and
  `console.error` with its structured logger, which emits only allowlisted event names and fields
  (method, route, status, durations, grant and connection IDs, error class and code) and drops
  free text.
- The library's `onError` option is set to that logger with the error code only.
- The Worker's and the object's `fetch` handlers have a top-level error boundary: generic 500 to
  the client, error class and code to the log.
- `wrangler.jsonc` sets `observability.logs.invocation_logs: false`.

## Why not the obvious alternative

- **Redacting log lines after the fact:** a log pipeline cannot know every secret's encodings;
  allowlisting what is written can.
- **Leaving invocation logs on for debugging:** every upstream callback URL would put an
  authorization code into Workers Logs.

## Consequences

Debugging production needs reproducing locally or adding an allowlisted field. Turning
invocation logs back on, or logging free text, breaks the secret scan's guarantee and needs a new
ADR. Tests: 001 step 1 (error boundary, logger), Signal step 5 (secret scan of every log line,
including the library's console output).
