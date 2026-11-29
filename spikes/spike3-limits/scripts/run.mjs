// Drives the Spike 3 Worker and records results/spike3.json.
//   node scripts/run.mjs            (BASE defaults to http://localhost:8789, UP to http://127.0.0.1:8790)
// Blocking tests (design): fail the process on any miss.
import { mkdir, writeFile, stat } from "node:fs/promises";

const BASE = process.env.BASE ?? "http://localhost:8789";
const UP = process.env.UP ?? "http://127.0.0.1:8790";
const results = { when: new Date().toISOString(), base: BASE, blocking: {}, measurements: {} };
let failed = false;

const get = async (p, init) => { const r = await fetch(BASE + p, init); const t = await r.text(); let b; try { b = JSON.parse(t); } catch { b = t; } return { status: r.status, body: b }; };
const up = async (p, init) => (await fetch(UP + p, init)).json();
const pct = (a, p) => { const s = [...a].sort((x, y) => x - y); return s[Math.min(s.length - 1, Math.ceil((p / 100) * s.length) - 1)]; };
function check(name, pass, detail) {
  results.blocking[name] = { pass, detail };
  console.log(`${pass ? "PASS" : "FAIL"} ${name} ${JSON.stringify(detail)}`);
  if (!pass) failed = true;
}

// ---- Blocking 1: 20 concurrent refreshes of one downstream token -> one successor.
for (const window of [0, 1]) {
  await get("/grant/init?id=g" + window);
  const rs = await Promise.all(Array.from({ length: 20 }, () => get(`/grant/refresh?id=g${window}&token=t1&window=${window}`)));
  const ok = rs.filter((r) => r.status === 200);
  const live = (await get("/grant/live?id=g" + window)).body;
  // Strict: exactly one 200, then the family is revoked by the replays.
  // Window: the first rotates, the second is accepted by D1 (invalidating the
  // first's successor), the rest are replay -> family revoked. Either way at
  // most one live token may exist at the end, and never two 200s in strict mode.
  const pass = window === 0 ? ok.length === 1 && live.live.length <= 1 : ok.length <= 2 && live.live.length <= 1;
  check(`grant_20_concurrent_refresh_${window ? "d1_window" : "strict"}`, pass, { successes: ok.length, live_tokens: live.live.length, family_revoked: live.revoked });
}

// ---- Blocking 2: 10 concurrent calls with an expired upstream token -> one upstream refresh.
await up("/reset");
await get("/conn/init?id=c1");
const calls = await Promise.all(Array.from({ length: 10 }, () => get("/conn/call?id=c1")));
let s = await up("/stats");
check("conn_10_concurrent_calls_one_upstream_refresh", s.refreshes === 1 && calls.every((c) => c.status === 200 && c.body.upstream_status === 200), { upstream_refreshes: s.refreshes, statuses: calls.map((c) => c.body.upstream_status ?? c.status) });

// ---- Blocking 3: crash between upstream refresh and write -> needs_reauth, old token never retried.
await up("/reset");
await get("/conn/init?id=c2");
const crashed = await get("/conn/call?id=c2&crash=1");
const afterCrash = await up("/stats");
const next = await get("/conn/call?id=c2");
const final = await up("/stats");
const status = (await get("/conn/status?id=c2")).body;
check("conn_crash_between_refresh_and_write_needs_reauth", crashed.status === 502 && next.status === 409 && final.refreshes === afterCrash.refreshes && afterCrash.refreshes === 1, { crash_status: crashed.status, next_status: next.status, upstream_refreshes: final.refreshes, conn: status.conn });

// ---- Blocking 4 (D1 side of the design): code redemption by one conditional UPDATE.
await get("/d1/init");
const reds = await Promise.all(Array.from({ length: 20 }, () => get("/d1/redeem?id=code-1")));
const changed = reds.reduce((n, r) => n + (r.body.changed ?? 0), 0);
check("d1_20_concurrent_code_redemptions_one_wins", changed === 1, { total_changed: changed });
const d1ms = [];
for (let i = 0; i < 15; i++) { await get("/d1/init"); d1ms.push((await get("/d1/redeem?id=code-1")).body.ms); }
results.measurements.d1_conditional_update_ms = { p50: pct(d1ms, 50), p95: pct(d1ms, 95), samples: d1ms.length };

// ---- Panic isolation.
{
  const mix = await Promise.all([get("/panic"), ...Array.from({ length: 5 }, () => get("/ok"))]);
  const after = await get("/ok");
  check("panic_in_one_request_leaves_others_served", mix.slice(1).every((r) => r.status === 200) && after.status === 200, { panic_status: mix[0].status, others: mix.slice(1).map((r) => r.status), after: after.status });
}

// ---- Fan-out wall time.
results.measurements.fanout_300ms_upstream = {};
for (const n of [1, 3, 6, 12]) {
  await up("/reset");
  const w = [];
  for (let i = 0; i < 8; i++) w.push((await get(`/fanout?n=${n}&ms=300`)).body.wall_ms);
  const st = await up("/stats");
  results.measurements.fanout_300ms_upstream[n] = { wall_ms_p50: pct(w, 50), wall_ms_p95: pct(w, 95), max_inflight_at_upstream: st.delay_max_inflight };
}

// ---- SSE: time to first byte, buffering, abort propagation.
results.measurements.sse = {};
for (const route of ["/sse-pass", "/sse-relay"]) {
  await up("/reset");
  const t0 = performance.now();
  const r = await fetch(`${BASE}${route}?events=6&delay=400`);
  const reader = r.body.getReader();
  const arrivals = [];
  let ttfb = null;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    const t = performance.now() - t0;
    ttfb ??= t;
    if (new TextDecoder().decode(value).includes("event: message")) arrivals.push(Math.round(t));
  }
  const gaps = arrivals.slice(1).map((t, i) => t - arrivals[i]);
  const buffered = arrivals.length > 1 && Math.max(...gaps) < 50; // everything arrived at once
  // Abort: open, read one event, abort, then see whether upstream noticed.
  await up("/reset");
  const ac = new AbortController();
  const r2 = await fetch(`${BASE}${route}?events=30&delay=300`, { signal: ac.signal });
  await r2.body.getReader().read();
  ac.abort();
  await new Promise((res) => setTimeout(res, 3000));
  const st = await up("/stats");
  results.measurements.sse[route] = { ttfb_ms: Math.round(ttfb), arrivals_ms: arrivals, buffered, upstream_saw_abort: st.sse_closed_early >= 1, upstream_completed_anyway: st.sse_completed };
  console.log(`SSE ${route}`, JSON.stringify(results.measurements.sse[route]));
}

// ---- Large bodies.
results.measurements.big = {};
for (const route of ["/big-stream", "/big-buffer", "/big-parse"]) {
  for (const mb of [1, 10, 50]) {
    const t0 = performance.now();
    let out;
    try { const r = await get(`${route}?mb=${mb}`); out = { status: r.status, ...(typeof r.body === "object" ? r.body : { text: String(r.body).slice(0, 200) }) }; } catch (e) { out = { error: String(e) }; }
    out.ms = Math.round(performance.now() - t0);
    results.measurements.big[`${route}?mb=${mb}`] = out;
    console.log(`BIG ${route} mb=${mb}`, JSON.stringify(out));
  }
}

// ---- Bundle size.
try {
  const w = await stat(new URL("../build/index_bg.wasm", import.meta.url));
  results.measurements.wasm_bytes = w.size;
} catch { /* not built */ }

await mkdir(new URL("../results/", import.meta.url), { recursive: true });
await writeFile(new URL("../results/spike3.json", import.meta.url), JSON.stringify(results, null, 2));
console.log(failed ? "BLOCKING TESTS FAILED" : "all blocking tests passed");
process.exit(failed ? 1 : 0);
