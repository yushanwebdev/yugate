#!/usr/bin/env bash
# The signal of docs/work/001-one-gateway-endpoint.md. Local only: no Cloudflare account or login.
#
# Stages run in order and stop at the first failure; each starts from state of its own, removed first,
# so two runs in a row behave alike. Where they sit in the Signal:
#   step 1  conformance (the official suite, both revisions; its authorization scenarios in gateway, authorize)
#   step 2  signal (the three clients, as written), reconnect (every era in depth)
#   step 3  vitest (tests), egress, passkeys, authorize, grants, connections, reconnect, mcp
#   step 4  mcp (availability under load)
#   step 5  scan (the scan checked against itself), signal (the scan over the real run)
#   step 6  signal (latency guard)
#   step 7  coverage
#   11      deployed (the --deployed check rehearsed against a local gateway)
# `--deployed <url> [--cold-start] [--waive <case-id>]...` (Plan step 11) runs none of these stages: it checks the
# gateway deployed at <url> over the internet (scripts/check-001/deployed.mjs, steps in docs/deploy.md).
# To add a stage: write stage_<name>, add it to the run list at the bottom, and add its cases to
# check-001/criteria.tsv.
set -euo pipefail
cd "$(dirname "$0")/.."
# Before any local state is touched: the deployed check needs no wrangler, fixtures, browser or port.
if [ "${1:-}" = "--deployed" ]; then
  shift
  exec node scripts/check-001/deployed.mjs "$@"
fi
rm -rf .wrangler/state/check-001*

PORT="${PORT:-8787}"
ISSUER="http://localhost:$PORT"
STATE=".wrangler/state/check-001"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/check-001.XXXXXX")"
LIVE="$WORK/live-passed"
: >"$LIVE"
SERVER=""
STUBS=""
# Keep wrangler out of the home directory (its dev registry and logs).
export WRANGLER_SEND_METRICS=false WRANGLER_LOG_PATH="$WORK/wrangler-logs"
export WRANGLER_REGISTRY_PATH="$WORK/registry" MINIFLARE_REGISTRY_PATH="$WORK/registry"

stop_gateway() {
  [ -n "$SERVER" ] || return 0
  kill "$SERVER" 2>/dev/null || true
  wait "$SERVER" 2>/dev/null || true
  SERVER=""
}
trap 'stop_gateway; [ -z "$STUBS" ] || kill "$STUBS" 2>/dev/null || true; rm -rf "$WORK"' EXIT

fail() {
  echo "FAIL [$CURRENT] $*" >&2
  if [ -f "$WORK/gateway.log" ]; then tail -20 "$WORK/gateway.log" >&2; fi
  exit 1
}
passed() { echo "$1" >>"$LIVE"; echo "  ok $1"; }
req() { curl -sS --noproxy '*' --max-time 10 "$@"; }
status() { req -o /dev/null -w '%{http_code}' "$@"; }
expect_status() { # expected, curl args...
  local want="$1" got
  shift
  got="$(status "$@")" || fail "$CASE: no answer from $*"
  [ "$got" = "$want" ] || fail "$CASE: expected $want, got $got for $*"
}

start_gateway() { # extra wrangler dev args...
  if req -o /dev/null "$ISSUER/" 2>/dev/null; then fail "port $PORT is already in use"; fi
  rm -rf "$STATE"
  node_modules/.bin/wrangler dev --local --ip 127.0.0.1 --port "$PORT" --persist-to "$STATE" \
    --var "YUGATE_ISSUER:$ISSUER" "$@" --show-interactive-dev-session=false >"$WORK/gateway.log" 2>&1 &
  SERVER=$!
  for _ in $(seq 1 60); do
    req -o /dev/null "$ISSUER/.well-known/oauth-authorization-server" 2>/dev/null && return 0
    kill -0 "$SERVER" 2>/dev/null || fail "wrangler dev exited"
    sleep 0.5
  done
  fail "wrangler dev did not answer within 30 s"
}

stage_install() {
  [ -x node_modules/.bin/conformance ] || fail "run: npm ci --ignore-scripts"
}

stage_static() {
  node_modules/.bin/tsc --noEmit -p tsconfig.json || fail typecheck
  node_modules/.bin/eslint . || fail lint
}

stage_tests() {
  node_modules/.bin/vitest run --silent=passed-only --reporter=default --reporter=json \
    --outputFile.json="$WORK/vitest.json" || fail "vitest"
}

stage_gateway() {
  start_gateway

  CASE=live-401
  req -D "$WORK/headers" -o /dev/null -X POST "$ISSUER/mcp" || fail "$CASE: no answer"
  grep -q '^HTTP/1.1 401' "$WORK/headers" || fail "$CASE: not 401"
  grep -qi "^www-authenticate: Bearer .*resource_metadata=\"$ISSUER/.well-known/oauth-protected-resource/mcp\"" \
    "$WORK/headers" || fail "$CASE: no resource_metadata"
  passed "$CASE"

  CASE=live-discovery
  req -f "$ISSUER/.well-known/oauth-protected-resource/mcp" | grep -q "\"resource\":\"$ISSUER/mcp\"" ||
    fail "$CASE: protected resource metadata"
  req -f "$ISSUER/.well-known/oauth-authorization-server" >"$WORK/as.json" || fail "$CASE: AS metadata"
  grep -q '"code_challenge_methods_supported":\["S256"\]' "$WORK/as.json" || fail "$CASE: S256 only"
  grep -q '"authorization_response_iss_parameter_supported":true' "$WORK/as.json" || fail "$CASE: iss"
  passed "$CASE"

  CASE=live-host-origin
  for path in /mcp /token /register; do
    expect_status 403 -X POST -H 'Host: evil.test' "$ISSUER$path"
    expect_status 403 -X POST -H 'Origin: https://evil.test' "$ISSUER$path"
  done
  expect_status 403 -H "Host: 127.0.0.1:$PORT" "$ISSUER/.well-known/oauth-authorization-server"
  passed "$CASE"

  CASE=live-edge
  expect_status 404 "$ISSUER/nothing"
  expect_status 405 "$ISSUER/mcp"
  head -c 20000 /dev/zero >"$WORK/big"
  expect_status 413 -X POST --data-binary "@$WORK/big" "$ISSUER/register"
  expect_status 413 -X POST -H 'Transfer-Encoding: chunked' --data-binary "@$WORK/big" "$ISSUER/token"
  passed "$CASE"

  CASE=live-as-metadata
  node_modules/.bin/conformance authorization --url "$ISSUER" \
    --scenario authorization-server-metadata-endpoint -o "$WORK/conformance" ||
    fail "$CASE: conformance scenario"
  passed "$CASE"

  stop_gateway
}

# Plan step 2: the lint rule, and the guard under workerd with the library's own CIMD fetch.
stage_egress() {
  CASE=egress-lint-sockets
  for code in 'import { connect } from "cloudflare:sockets"; connect;' 'await import("cloudflare:sockets");' \
    'export * from "cloudflare:sockets";'; do
    if echo "$code" | node_modules/.bin/eslint --stdin --stdin-filename src/egress/probe.ts >"$WORK/lint.log"; then
      fail "$CASE: lint allows: $code"
    fi
    grep -q 'ADR-0005' "$WORK/lint.log" || fail "$CASE: refused for another reason: $code"
  done
  passed "$CASE"

  CASE=live-egress
  node test/egress/live-stubs.mjs "$WORK/ports" "$WORK/stubs.log" &
  STUBS=$!
  for _ in $(seq 1 50); do [ -s "$WORK/ports" ] && break; sleep 0.1; done
  read -r doh cimd elsewhere <"$WORK/ports" || fail "$CASE: stubs did not start"
  start_gateway --var "YUGATE_DEV_DOH_URL:http://127.0.0.1:$doh/dns-query" --var "YUGATE_DEV_ORIGINS:{\
\"https://cimd.test\":\"http://127.0.0.1:$cimd\",\"https://elsewhere.test\":\"http://127.0.0.1:$elsewhere\",\
\"https://private.test\":\"http://127.0.0.1:$elsewhere\"}"
  # The token endpoint answers only for grants it has a record of, and looks the client up for them,
  # which fetches its metadata document. Seed one grant per client; an unknown one reaches no stub.
  n=0
  for url in https://cimd.test/redirect.json https://cimd.test/to-private.json https://private.test/c.json; do
    n=$((n + 1))
    token="$(node test/e2e/grants/seed.mjs "$STATE" "$url" "$n")" || fail "$CASE: could not seed a grant for $url"
    req -o /dev/null -X POST "$ISSUER/token" -d grant_type=refresh_token -d "refresh_token=$token" \
      --data-urlencode "client_id=$url" || fail "$CASE: no answer for $url"
  done
  grep -v '"server":"doh"' "$WORK/stubs.log" >"$WORK/arrived" || fail "$CASE: nothing reached the stubs"
  printf '{"server":"%s","path":"%s","credentials":false}\n' \
    cimd /redirect.json elsewhere /moved cimd /to-private.json >"$WORK/expected"
  diff "$WORK/expected" "$WORK/arrived" || fail "$CASE: wrong requests reached the stubs"
  grep -q '"name":"private.test"' "$WORK/stubs.log" || fail "$CASE: private.test was never looked up"
  passed "$CASE"
  stop_gateway
  kill "$STUBS" && STUBS=""
}

# Plan step F: each fixture's smoke test, the vendored server's SOURCE hashes among them.
stage_fixtures() {
  node --test --test-timeout=30000 --test-reporter=spec --test-reporter-destination=stdout \
    --test-reporter=./test/fixtures/lib/case-reporter.mjs --test-reporter-destination="$WORK/fixtures-passed" \
    'test/fixtures/smoke/*.smoke.mjs' || fail "fixture smoke tests"
  cat "$WORK/fixtures-passed" >>"$LIVE"

  # The gateway under workerd reaches the running fixtures through the egress guard's dev mapping.
  CASE=live-fixtures
  node scripts/fixtures.mjs --manifest "$WORK/fixtures.json" --record-dir "$WORK/records" &
  STUBS=$!
  for _ in $(seq 1 100); do [ -s "$WORK/fixtures.json" ] && break; sleep 0.1; done
  [ -s "$WORK/fixtures.json" ] || fail "$CASE: fixtures did not start"
  gateway_var() { node -p "require(process.argv[1]).env.$2" "$1"; }
  start_gateway --var "YUGATE_DEV_DOH_URL:$(gateway_var "$WORK/fixtures.json" YUGATE_DEV_DOH_URL)" \
    --var "YUGATE_DEV_ORIGINS:$(gateway_var "$WORK/fixtures.json" YUGATE_DEV_ORIGINS)"
  # The token endpoint looks the client of a known grant up, which fetches its metadata document.
  token="$(node test/e2e/grants/seed.mjs "$STATE" https://cimd.test/modern.json 1)" || fail "$CASE: could not seed a grant"
  req -o /dev/null -X POST "$ISSUER/token" -d grant_type=refresh_token -d "refresh_token=$token" \
    --data-urlencode client_id=https://cimd.test/modern.json || fail "$CASE: no answer"
  grep -q '"path":"/modern.json"' "$WORK/records/cimdfix.jsonl" || fail "$CASE: cimdfix got no request"
  grep -q 'name=cimd.test' "$WORK/records/dohfix.jsonl" || fail "$CASE: dohfix was not asked"
  passed "$CASE"
  stop_gateway
  kill "$STUBS" && wait "$STUBS" && STUBS=""
}

# Owner sign-in in headless Chromium; starts and stops its own gateway on a localhost issuer.
stage_passkeys() {
  node test/e2e/passkeys/run.mjs "$LIVE" "$WORK" "$PORT" || fail "passkeys"
}

# Plan step 4: consent and approval in headless Chromium against the fixtures, and the conformance
# authorization-code-grant scenario; starts and stops its own gateway.
stage_authorize() {
  node test/e2e/authorize/run.mjs "$LIVE" "$WORK" "$PORT" || fail "authorize"
}

# Plan step 5: the `yugate` command line; starts the fixtures and its own gateway on a localhost issuer.
stage_cli() {
  node test/e2e/cli/run.mjs "$LIVE" "$WORK" "$PORT" || fail "cli"
}

# Plan step 6: grants listed and revoked with the real command line, refresh reuse and the token
# endpoint from outside; starts the fixtures and its own gateway on a localhost issuer.
stage_grants() {
  node test/e2e/grants/run.mjs "$LIVE" "$WORK" "$PORT" || fail "grants"
}

# Plan step 7: the gateway core with the keyfix fixture behind it, for all three protocol revisions,
# and the availability check of criterion 13; starts the fixtures and its own gateway.
stage_mcp() {
  node test/e2e/mcp/run.mjs "$LIVE" "$WORK" "$PORT" || fail "mcp"
}

# Signal step 1: the vendored reference server (hash-checked by the fixtures) connected as `conf`
# behind the gateway, and the official suite run through the test adapter for both revisions. It also
# fails when a scenario of the frozen set has no results or a skipped check is not allowed.
stage_conformance() {
  node test/e2e/conformance/run.mjs "$LIVE" "$WORK" "$PORT" || fail "conformance"
}

# Plan step 8: OAuth upstream connections with the real command line and a passkey on the ticket page,
# two accounts on one upstream, the callback attacks, a restart mid-flow, refresh races and a redirected
# token endpoint; starts the fixtures and its own gateway.
stage_connections() {
  node test/e2e/connections/run.mjs "$LIVE" "$WORK" "$PORT" || fail "connections"
}

# Plan step 9: reconnect elicitation per protocol era behind the real stack: three harnesses, tokens
# revoked at the upstream, the link followed with a passkey, the retry, link and requestState misuse;
# starts the fixtures and its own gateway.
stage_reconnect() {
  node test/e2e/reconnect/run.mjs "$LIVE" "$WORK" "$PORT" || fail "reconnect"
}

# Signal steps 2, 5 and 6: the setup of the Signal through the command line, the three scripted clients
# (tool lists, calls, the other profile, a profile change, progress, reconnect), the latency guard, and
# the secret scan over every response, log line, fixture recording and stored file.
stage_signal() {
  node test/e2e/signal/run.mjs "$LIVE" "$WORK" "$PORT" || fail "signal"
}

# Signal step 5, the scan itself: clean sources pass, and a canary planted in each source fails it.
stage_scan() {
  node scripts/check-001/scan.mjs "$LIVE" || fail "the secret scan does not catch a planted canary"
}

# Plan step 11, rehearsed: `--deployed` run against a local gateway with the fixtures, the owner's step done in
# headless Chromium. It shows the check's logic, not Cloudflare: the real run is docs/deploy.md; starts its own gateway.
stage_deployed() {
  node test/e2e/deployed/run.mjs "$LIVE" "$WORK" "$PORT" || fail "deployed rehearsal"
}

stage_coverage() {
  node scripts/check-001/coverage.mjs "$WORK/vitest.json" "$LIVE" || fail "coverage"
}

[ $# -eq 0 ] || { echo "FAIL: unknown argument $1 (the one option is --deployed <url>)" >&2; exit 2; }
for CURRENT in install static tests scan gateway egress fixtures passkeys authorize cli conformance signal grants connections reconnect mcp deployed coverage; do
  echo "== $CURRENT"
  "stage_$CURRENT"
done
echo "check-001: every stage passed (criterion 12 is the --deployed check, docs/deploy.md)"
