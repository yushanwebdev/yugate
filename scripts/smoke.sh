#!/usr/bin/env bash
# Post-deploy checks against the live hostnames. Retries, because a new custom
# domain can take a few minutes to get its certificate.
# Usage: smoke.sh <gateway-host> <admin-host>
set -u
gw="${1:?gateway host}"; admin="${2:?admin host}"
scheme="${SMOKE_SCHEME:-https}"
tries="${SMOKE_TRIES:-12}"; pause="${SMOKE_PAUSE:-15}"

retry() { # description, command...
  local what="$1"; shift
  for ((i = 1; i <= tries; i++)); do
    if out="$("$@" 2>&1)"; then echo "ok   $what"; return 0; fi
    sleep "$pause"
  done
  echo "FAIL $what: $out"; return 1
}

discovery() {
  local body
  body="$(curl -fsS --max-time 10 "$scheme://$gw/.well-known/oauth-authorization-server")" || return 1
  [ "$(printf '%s' "$body" | jq -r .issuer)" = "$scheme://$gw" ] || { echo "issuer is not $scheme://$gw"; return 1; }
}

mcp_challenge() {
  local head
  head="$(curl -sS --max-time 10 -o /dev/null -D - -X POST -H 'content-type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"ping"}' "$scheme://$gw/mcp")" || return 1
  printf '%s' "$head" | head -1 | grep -q ' 401' || { echo "expected 401 without a token"; return 1; }
  printf '%s' "$head" | grep -qi '^www-authenticate:.*resource_metadata' || { echo "401 lacks the resource_metadata challenge"; return 1; }
}

admin_gated() {
  local code
  code="$(curl -sS --max-time 10 -o /dev/null -w '%{http_code}' "$scheme://$admin/admin")" || return 1
  case "$code" in
    200) echo "admin shell answered 200 without an Access assertion"; return 1 ;;
    301|302|303|307|308|401|403|404) return 0 ;;
    *) echo "unexpected status $code"; return 1 ;;
  esac
}

fail=0
retry "discovery document names the gateway as issuer" discovery || fail=1
retry "/mcp without a token is a 401 with a resource_metadata challenge" mcp_challenge || fail=1
retry "admin hostname refuses a request with no Access assertion" admin_gated || fail=1
exit "$fail"
