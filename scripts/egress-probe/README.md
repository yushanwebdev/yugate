# Egress probe

A throwaway Worker for 001 Plan step 11. It records, from Cloudflare's deployed network, what yugate's
egress guard (ADR-0005) depends on:

1. Whether a DNS-over-HTTPS `fetch` to `https://cloudflare-dns.com/dns-query` works, sent the way
   `src/egress/resolve.ts` sends it (A and AAAA, `Accept: application/dns-json`, `redirect: "manual"`, 3 s abort).
2. Whether `node:dns` works (it is only the backup, and in workerd it is itself a `fetch` to the same DoH URL).
3. What an unguarded `fetch` does for the IP literals `127.0.0.1`, `10.0.0.1`, `192.168.0.1`, `169.254.169.254`
   and `[::1]`, and for public hostnames that resolve to private addresses. The wildcard-DNS services used are
   `nip.io` (`127.0.0.1.nip.io`, `10.0.0.1.nip.io`, `192.168.0.1.nip.io`, `169.254.169.254.nip.io`) and `sslip.io`
   (`127.0.0.1.sslip.io`, `169.254.169.254.sslip.io`, `--1.sslip.io` for `::1`). This is the evidence for
   decision O2, option A.

It answers only `GET /run` with a bearer token (the secret `PROBE_TOKEN`), and the targets are fixed in
`worker.mjs`, so nothing in a request chooses what it fetches. Without the secret it answers 503 to everything.
It has the same compatibility date and flags as yugate, `global_fetch_strictly_public` included.

Run these from the repository root. They are the owner's to run: they touch the Cloudflare account.

```sh
# 1. Deploy (workers.dev: https://yugate-egress-probe.yushanwebdev.workers.dev). It refuses everything until step 2.
npx --no-install wrangler deploy --config scripts/egress-probe/wrangler.jsonc

# 2. Give it a token. The token stays in this shell and on the probe; it is deleted with the probe.
export EGRESS_PROBE_TOKEN="$(openssl rand -hex 24)"
printf '%s' "$EGRESS_PROBE_TOKEN" | npx --no-install wrangler secret put PROBE_TOKEN --config scripts/egress-probe/wrangler.jsonc

# 3. Run it, print the summary and keep the JSON for the deployed check. Exits non-zero if DoH fails.
mkdir -p .scratch
node scripts/egress-probe/run.mjs https://yugate-egress-probe.yushanwebdev.workers.dev .scratch/egress-probe.json

# 4. Delete it once the result is saved.
npx --no-install wrangler delete --name yugate-egress-probe --config scripts/egress-probe/wrangler.jsonc
unset EGRESS_PROBE_TOKEN
```

`.scratch/` is never committed. `scripts/check-001.sh --deployed` takes the saved file from `EGRESS_PROBE_RESULT`
(see `docs/deploy.md`).

If step 3 fails because DoH does not work from the deployed network, stop: the 001 work file treats that as a
blocker that needs a new decision (the `node:dns` backend is not independent of DoH in workerd), not an
automatic switch.
