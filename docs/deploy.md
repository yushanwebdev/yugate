# Deploy runbook (001 Plan step 11)

The order of step 11 of [the 001 work file](work/001-one-gateway-endpoint.md): what runs, who runs it, what
to look at. Everything here touches the owner's Cloudflare account, so the owner runs it (AGENTS.md: ask a human
before deploying or changing secrets). The hostname is `gate.yushanweb.dev`, a zone on the owner's account; the
Worker is `yugate`; the account's workers.dev subdomain is `yushanwebdev`. Run from the repository root after
`npm ci --ignore-scripts`, with `npx --no-install wrangler login` done once.

## 0. Before anything

Rate Limiting namespace ids `1001` and `1002` (`ratelimits` in `wrangler.jsonc`) must be unused in the account. If
a deploy refuses one, change it in `wrangler.jsonc` and say so in the work file. The account's other Worker
(`yumail-worker`) is not touched by anything below.

## 1. Egress probe (throwaway, answers the O2 evidence)

Commands, with what each does, are in [scripts/egress-probe/README.md](../scripts/egress-probe/README.md): deploy the
probe, give it a token, run it (`run.mjs` saves `.scratch/egress-probe.json` and exits non-zero if a DoH `fetch`
does not work from Cloudflare's network), delete it. If the run fails, stop: the work file makes that a blocker that
needs a new decision.

## 2. Secrets

The key-encryption key. Losing it loses every stored credential (ADR-0004), so record it offline before it is
put. The first `secret put` on a Worker that does not exist yet asks whether to create it: answer yes.

```sh
KEK="$(openssl rand -base64 32)"
echo "$KEK"   # copy it to the offline record now
printf '%s' "$KEK" | npx --no-install wrangler secret put YUGATE_KEK_K1 --name yugate
unset KEK
```

The one-time setup secret (32 random bytes, base64url). Keep it for step 4; it is deleted in step 5.

```sh
SETUP="$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')"
echo "$SETUP"   # needed once, at /setup
printf '%s' "$SETUP" | npx --no-install wrangler secret put YUGATE_SETUP_SECRET --name yugate
unset SETUP
```

## 3. Deploy

```sh
npm run deploy
```

It runs `wrangler deploy --domain gate.yushanweb.dev --var YUGATE_ISSUER:https://gate.yushanweb.dev`: the Custom
Domain and the issuer live there, not in `wrangler.jsonc` (see AGENTS.md Gotchas). The deploy refuses if
`YUGATE_KEK_K1` is not set. Afterwards `curl -i -X POST https://gate.yushanweb.dev/mcp` answers 401 with a
`WWW-Authenticate` header. If it answers 500, the issuer did not arrive.

## 4. First passkey (owner, in a browser)

Open https://gate.yushanweb.dev/setup, enter the setup secret, register the passkey. Use a hardware key or the
platform authenticator the owner trusts: it is the only way in.

## 5. Delete the setup secret

```sh
npx --no-install wrangler secret delete YUGATE_SETUP_SECRET --name yugate
```

`/setup` answers 410 from the first passkey on, with or without the secret; the delete is what the criterion asks.

## 6. Command line sign-in

```sh
export YUGATE_URL=https://gate.yushanweb.dev
node cli/yugate.mjs login
```

## 7. GitHub connection, in the `default` profile

The label must be `github` (tool names are `github__<tool>`; the deployed check calls `github__get_me`). The URL of
the hosted GitHub MCP server is `https://api.githubcopilot.com/mcp/`. With a read-only fine-grained personal access
token as the API key:

```sh
printf '%s\n' "<token>" | node cli/yugate.mjs connection add github https://api.githubcopilot.com/mcp/ --api-key-stdin --profile default --yes
node cli/yugate.mjs connection list
```

GitHub's own sign-in with `--oauth` (then `yugate connection signin github` and `yugate connection confirm github`)
is the other route; whether the hosted server accepts a client yugate registers was not checked from here. If
the first call fails, `connection list` says how the connection stands. The check's own call is set with
`DEPLOYED_GITHUB_TOOL` (and `DEPLOYED_GITHUB_ARGS`) if `github__get_me` is not the tool to use.

## 8. The four harnesses

In each of Claude Code, Codex CLI, Claude Desktop and Antigravity, add the one URL `https://gate.yushanweb.dev/mcp`,
sign in with the passkey and approve it for the `default` profile, then call a GitHub tool once. Then
`claude mcp list` and `codex mcp list` show yugate as connected. Antigravity takes a hand-pasted code: that is the
consent page tested with it.

The check matches grants to harnesses by the client name each registered under (Claude Code, Codex, Claude Desktop or
`Claude`, Antigravity). A client name is self-declared, so this is a prompt for the owner's eyes, not proof. If a name
differs, `node cli/yugate.mjs grant list` shows it; map it with
`DEPLOYED_HARNESS_NAMES='{"claude-desktop":"^Claude AI$"}'` (keys `claude-code`, `codex-cli`, `claude-desktop`,
`antigravity`; values are regular expressions, case-insensitive).

## 9. The deployed check

```sh
export EGRESS_PROBE_RESULT=.scratch/egress-probe.json
export DEPLOYED_SECOND_HOSTNAME_URL=https://yugate.yushanwebdev.workers.dev   # must NOT serve the gateway
scripts/check-001.sh --deployed https://gate.yushanweb.dev --cold-start --waive deployed-foreign-host
```

The run needs the owner for one step, and for a second one with `--cold-start`. First it prints an authorize URL for a
client called `yugate check-001 (revoke me)`. Open it, sign in with the passkey, approve it for `default`. That grant is
the `/mcp` token of the latency and GitHub cases; the check keeps it in memory only and revokes it at the end (and
confirms the next request is refused). It takes about 20 minutes with `--cold-start` (15.5 idle minutes).

The `yugate` cases that need your admin session (`grant list`, `profile list`) run before the idle time. Your admin
session ends after 15 idle minutes, and the check sends no admin request during the idle time (it would wake the object
and spoil the cold start), so when the idle time is over the session has ended. The check then prints `Owner action` with
the command: in another terminal run `node cli/yugate.mjs login --url https://gate.yushanweb.dev` (with the same
`YUGATE_CONFIG_DIR` if you set one) and sign in with the passkey. The check polls for 5 minutes (`DEPLOYED_RELOGIN_SECONDS`),
then revokes its own grant. If nobody signs in in time, `deployed-check-grant-revoked` FAILS and names the grant id and the
exact revoke command: the grant is still active until you run it. Without the flag the cold start is NOT CHECKED, and
the run fails unless it is waived too (`--waive deployed-cold-start`), which is fine for a first pass.

Each case prints `ok`, `FAIL`, `NOT CHECKED` (with why) or `WAIVED`. Exit 0 means every case passed or was waived by
name; the waivers are printed again in the summary, and a failed case cannot be waived. What the cases are, and what
cannot be checked:

| Case | Checks |
|---|---|
| `deployed-url`, `deployed-401-challenge`, `deployed-metadata` | https; the 401 names this origin's protected resource metadata; issuer equals the URL, PKCE S256 only, `iss` advertised |
| `deployed-origin-403` | a foreign `Origin` gets 403 on `/mcp`, `/token`, `/register` |
| `deployed-foreign-host` | **Not checkable over the internet**: Cloudflare routes by Host, so a request with a foreign Host never reaches the Worker. Always NOT CHECKED, hence the standing waiver. Covered locally (`live-host-origin`, `test/edge.test.ts`) |
| `deployed-second-hostname` | the workers.dev address does not serve the gateway (needs `DEPLOYED_SECOND_HOSTNAME_URL`) |
| `deployed-setup-410`, `deployed-setup-secret-deleted` | `/setup` answers 410; `wrangler secret list` (the owner's login) shows no `YUGATE_SETUP_SECRET` and shows `YUGATE_KEK_K1` |
| `deployed-egress-probe` | the saved probe result passed its DoH check |
| `deployed-owner-approval`, `deployed-github-call` | the owner's step above; `github__get_me` returns a result (content not printed) |
| `deployed-latency-warm` | p95 over 200 warm `tools/call` of: wall time at the client, minus Server-Timing `upstream`, minus an edge baseline, is at most 15 ms. The baseline is the wall time of a request the Worker answers itself (`/mcp` with no token, 401, never reaching the object), sent just before each call on the same kept-alive connection, and the median of the baselines around the call is used, so network drift cancels. Server-Timing `total` minus `upstream` is printed as information only: in production the Workers clock advances only on I/O, so it reads 0 and cannot see CPU or the hop to the object. The Target says "for a client near the Durable Object's location": run it from a place near it |
| `deployed-cold-start` | after 15.5 idle minutes the first call is at most 300 ms over the warm baseline. Both sides open a new connection: the call is wall time minus `upstream`, the baseline is the median of 5 new-connection warm calls (wall minus `upstream`) taken just before the idle time. The line prints wall, upstream and baseline |
| `deployed-harness-grants`, `deployed-harness-tool-calls` | `yugate grant list --json` shows each harness active for `default`; each has a recorded successful tool call (`lastToolOkAt`). That record does not say which tool, so it counts as a GitHub call only while `default` holds `github` alone; otherwise NOT CHECKED |
| `deployed-mcp-list` | `claude mcp list` and `codex mcp list` name the gateway as connected (a line-level match; NOT CHECKED if a CLI is not installed) |
| `deployed-check-grant-revoked` | the check's own grant is revoked and its token refused at once. After the cold start it needs your admin session: see the second owner step above |

Not covered by any script, for the owner to record in Evidence from Workers observability and the request log: the
p50 and p99 CPU time per MCP request over the observation, and per harness the protocol revision it spoke, how it
registered, whether it declared URL-mode elicitation and the longest tool name it accepted.

## 10. Afterwards

Record the output of step 9, the probe's JSON summary and the evidence above in the work file's Evidence, and tick
criterion 12 there. Do not edit its Decisions section. Delete `.scratch/egress-probe.json` once recorded if it should
not stay on disk.

To take the gateway down: `npx --no-install wrangler delete --name yugate` (this deletes its Durable Object and
every stored grant and credential) and remove the Custom Domain in the Cloudflare dashboard if it stays behind.
