# Fixtures for 001

Local stand-ins for everything outside yugate. All listen on free loopback ports; secrets are made
anew each run. `node scripts/fixtures.mjs --manifest <file> [--record-dir <dir>]` starts them all
until SIGINT or SIGTERM. In Node, `startFixtures({ recordDir })` from `lib/all.mjs` does the same.

The manifest is JSON: `fixtures.<name>.{url,port,control,tlsPort}`, `env` (`YUGATE_DEV_ORIGINS`,
`YUGATE_DEV_DOH_URL`: pass both to `wrangler dev` with `--var`, with a loopback issuer) and
`canaries.{workAccount,personalAccount,keyfixKey,preRegisteredClient}`.

| Name | Gateway sees | What it is |
|---|---|---|
| `oauthfix` | `https://oauthfix.test` (MCP at `/mcp`) | OAuth upstream and its authorization server; accounts `work`, `personal`; tools `whoami`, `count` |
| `keyfix` | `https://keyfix.test` (`/mcp`) | API-key upstream, key `canaries.keyfixKey` as `Authorization: Bearer` |
| `cimdfix` | `https://cimd.test` | `/modern.json`, `/html.json`, `/changeable.json`, `/slow*.json` |
| `elsewhere` | `https://elsewhere.test` | Records, answers an empty 404 |
| `conf` | `https://conf.test` (`/mcp`) | The vendored conformance reference server; **no recorder or control API** |
| `dohfix` | `YUGATE_DEV_DOH_URL` | DoH JSON answers from a table |

## Recorders

`--record-dir` gets `<name>.jsonl` (`cimdfix.jsonl`, `dohfix.jsonl`, ...), one line per request,
written on arrival: `{fixture, seq, time, method, path, query, headers, body, rpc?: {method, name}}`.
`GET <control>/requests` also has the answered `status`.

## Control API (every fixture but `conf`; separate port, never recorded)

`match` is any of `{method, path (may end in *), rpcMethod, tool, grantType}`; all must be equal.

| Route | Does |
|---|---|
| `GET /requests?since=<seq>`, `GET /requests/wait?since=<seq>&n=1` | `{requests}`; `wait` returns once n more arrived |
| `DELETE /requests` | Forget them (the JSONL file stays) |
| `POST /holds {match, at: "response"\|"request", count}` | `{id}`. `response` (default): handled, answer held |
| `GET /holds/<id>/wait?n=1&timeoutMs=5000` | Returns when n requests reached the hold (408 on timeout) |
| `POST /holds/<id>/release {n?}` | Release all and remove the hold, or the n oldest and keep it |
| `DELETE /holds` | Release everything, barriers too |
| `POST /faults {match, status, headers, body, count}`, `DELETE /faults` | Answer matching requests with this instead (redirects, errors) |
| `GET /barriers/<name>/wait?n=1`, `POST /barriers/<name>/release` | A named point inside a tool; stays open until reset |
| `POST /reset` | Release, drop faults, records, and this fixture's state and config |

## Per fixture

- **oauthfix.** `POST /config {autoApprove: "work"|"personal"|null, issAdvertised, iss:
  "correct"|"omit"|"wrong", dcr, accessTtl}`; `GET /state` (clients, every token with account and
  status, `refreshes`, `refreshReuse`); `POST /expire-access-tokens {account?}` (refresh still
  works); `POST /revoke-tokens {account?}`. Refresh tokens are strictly single use: a second
  presentation revokes the family. DCR at `/register`; revocation at `/revoke`. The pre-registered
  client takes any `https` or loopback redirect whose path starts with `/connections/callback`.
  `count {steps, delayMs, barrier}` sends progress `<account> i/steps`.
- **A browser and oauthfix.** Without `autoApprove`, `/authorize` shows buttons
  `Sign in as work|personal`. Playwright does not intercept redirected requests, so use Chromium's
  `--host-resolver-rules="MAP oauthfix.test 127.0.0.1:<tlsPort>"` with `ignoreHTTPSErrors`
  (`tlsPort` needs `openssl`). Not yet tried with a real browser.
- **keyfix.** `POST /config {authHeader, echoInDescription, ttlMs, extraTools: [names],
  reverseOrder}`. Tools: `whoami`; `slow {tag, steps, delayMs, barrier}` (progress `<tag> i/steps`,
  held after the first step by `barrier`); `echo_credential {into:
  result|error|protocol_error|progress|structured|log|http_error, encoding:
  raw|base64|base64url|url|json|all}`; `described` (carries the key only with `echoInDescription`);
  `invisible_description` (zero-width and bidi characters, 10 KB); `resource_content`;
  `needs_input` (`InputRequiredResult`). A failing catalog: a fault on `{rpcMethod: "tools/list"}`.
- **cimdfix.** `PUT /documents/<name>.json` merges fields into a document (creating it), `null`
  removes it. Redirect URI `http://127.0.0.1:7777/callback`. `/slow*.json` answer when the `slow`
  barrier is released, or after 15 s.
- **dohfix.** `PUT /table {"<name>": {a, aaaa, cname, ttl, status, tc, http, delayMs} | null}`.
  Defaults (see `dohfix.mjs`): the fixture names are public; `private`, `loopback`, `linklocal`,
  `mapped`, `nat64`, `6to4`, `teredo`, `mixed`, `cname-internal`, `servfail`, `truncated`, `empty`,
  `error`, `slow` (all `.test`) cover the refusals. The gateway caches answers up to their TTL.
