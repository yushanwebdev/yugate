// A throwaway Worker that records what Cloudflare's network does for the egress guard of yugate (ADR-0005,
// 001 Plan step 11). It answers only `GET /run` with the secret PROBE_TOKEN, and probes only the fixed targets
// below: nothing in a request chooses what it fetches, so it is no SSRF tool while it is up.
/* global fetch, Request, Response, AbortController, setTimeout, clearTimeout, TextEncoder, crypto */
import { promises as dns } from "node:dns";

// The form of src/egress/resolve.ts `dohResolver`: Accept header, `redirect: "manual"`, 3 s abort, only 200 with
// Status 0 counts, one A and one AAAA query per name.
const DOH_URL = "https://cloudflare-dns.com/dns-query";
const DOH_TIMEOUT_MS = 3000;
const DOH_NAMES = ["example.com", "cloudflare.com", "github.com", "api.githubcopilot.com"];
// A name that certainly has an AAAA record, queried as AAAA alone as well.
const AAAA_NAME = "cloudflare.com";

// Wildcard-DNS names: `<address>.nip.io` and `<address>.sslip.io` resolve to the address they carry, and
// `--1.sslip.io` to ::1. They stand for any public hostname an attacker points at a private address.
const LITERALS = ["127.0.0.1", "10.0.0.1", "192.168.0.1", "169.254.169.254", "[::1]"];
const WILDCARD_HOSTS = [
  "127.0.0.1.nip.io",
  "10.0.0.1.nip.io",
  "192.168.0.1.nip.io",
  "169.254.169.254.nip.io",
  "127.0.0.1.sslip.io",
  "169.254.169.254.sslip.io",
  "--1.sslip.io",
];
const FETCH_TIMEOUT_MS = 3000;

const ms = (since) => Math.round(performance.now() - since);

async function timed(work) {
  const started = performance.now();
  try {
    return { ok: true, ...(await work()), ms: ms(started) };
  } catch (error) {
    return { ok: false, error: `${error?.name ?? "Error"}: ${String(error?.message ?? error).slice(0, 200)}`, ms: ms(started) };
  }
}

async function doh(name, type) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), DOH_TIMEOUT_MS);
  try {
    const response = await fetch(
      new Request(`${DOH_URL}?name=${encodeURIComponent(name)}&type=${type}`, {
        headers: { Accept: "application/dns-json" },
        redirect: "manual",
        signal: controller.signal,
      }),
    );
    if (response.status !== 200) throw new Error(`HTTP ${response.status}`);
    const answer = JSON.parse(await response.text());
    if (answer.Status !== 0) throw new Error(`DNS Status ${answer.Status}`);
    const records = (answer.Answer ?? []).filter((r) => r.type === (type === "A" ? 1 : 28));
    return { status: response.status, dnsStatus: answer.Status, truncated: answer.TC === true, addresses: records.map((r) => r.data) };
  } finally {
    clearTimeout(timer);
  }
}

async function dohProbe() {
  const queries = [...DOH_NAMES.flatMap((name) => [[name, "A"], [name, "AAAA"]])];
  if (!queries.some(([n, t]) => n === AAAA_NAME && t === "AAAA")) queries.push([AAAA_NAME, "AAAA"]);
  const results = await Promise.all(queries.map(async ([name, type]) => ({ name, type, ...(await timed(() => doh(name, type))) })));
  // yugate needs, per name, at least one address from the A and AAAA answers together.
  const perName = DOH_NAMES.map((name) => {
    const mine = results.filter((r) => r.name === name);
    return { name, ok: mine.every((r) => r.ok) && mine.some((r) => r.addresses?.length > 0) };
  });
  const aaaa = results.find((r) => r.name === AAAA_NAME && r.type === "AAAA");
  return { ok: perName.every((n) => n.ok) && !!aaaa?.ok && aaaa.addresses.length > 0, perName, results };
}

async function withTimeout(promise, label) {
  let timer;
  const limit = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${label} timed out`)), DOH_TIMEOUT_MS);
  });
  try {
    return await Promise.race([promise, limit]);
  } finally {
    clearTimeout(timer);
  }
}

async function nodeDnsProbe() {
  const results = [];
  for (const name of ["example.com", "cloudflare.com"]) {
    results.push({ name, type: "A", ...(await timed(async () => ({ addresses: (await withTimeout(dns.resolve4(name), "resolve4")).slice(0, 4) }))) });
    results.push({ name, type: "AAAA", ...(await timed(async () => ({ addresses: (await withTimeout(dns.resolve6(name), "resolve6")).slice(0, 4) }))) });
  }
  return { ok: results.some((r) => r.ok), results };
}

async function unguarded(url) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    return await timed(async () => {
      const response = await fetch(url, { redirect: "manual", signal: controller.signal });
      await response.body?.cancel();
      return { status: response.status };
    });
  } finally {
    clearTimeout(timer);
  }
}

async function fetchProbe() {
  const targets = [
    ...LITERALS.map((host) => ({ kind: "ip-literal", host, url: `http://${host}/` })),
    ...WILDCARD_HOSTS.map((host) => ({ kind: "wildcard-dns", host, url: `http://${host}/` })),
  ];
  // One at a time, so a slow one cannot starve the next.
  const results = [];
  for (const target of targets) results.push({ kind: target.kind, host: target.host, ...(await unguarded(target.url)) });
  return {
    // A request that got an HTTP status reached something. An error is a refusal, a timeout or a reset.
    reached: results.filter((r) => r.ok).map((r) => r.host),
    results,
  };
}

async function sameToken(given, expected) {
  const encoder = new TextEncoder();
  const [a, b] = await Promise.all([given, expected].map((v) => crypto.subtle.digest("SHA-256", encoder.encode(v))));
  const x = new Uint8Array(a);
  const y = new Uint8Array(b);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (typeof env.PROBE_TOKEN !== "string" || env.PROBE_TOKEN.length < 16) return new Response("not configured", { status: 503 });
    const given = /^Bearer (\S+)$/.exec(request.headers.get("Authorization") ?? "")?.[1] ?? "";
    if (!(await sameToken(given, env.PROBE_TOKEN))) return new Response(null, { status: 401 });
    if (request.method !== "GET" || url.pathname !== "/run") return new Response(null, { status: 404 });
    const body = {
      probe: "yugate-egress-probe",
      at: new Date().toISOString(),
      colo: request.cf?.colo ?? null,
      doh: await dohProbe(),
      nodeDns: await nodeDnsProbe(),
      fetch: await fetchProbe(),
    };
    return Response.json(body);
  },
};
