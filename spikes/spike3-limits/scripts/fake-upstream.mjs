// Fake upstream for Spike 3: latency, payload size, SSE, token rotation with
// reuse detection, and counters. Run on an external host for the real test;
// locally it listens on 127.0.0.1:8790.
import http from "node:http";

const PORT = Number(process.env.PORT ?? 8790);
const stats = { refreshes: 0, refresh_reuse: 0, tool_calls: 0, tool_401: 0, sse_open: 0, sse_closed_early: 0, sse_completed: 0, delay_inflight: 0, delay_max_inflight: 0 };
let validAccess = new Set(["a-live"]);
let refreshCurrent = "r0";
let refreshPrev = new Set();
let n = 0;

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://x");
  const json = (code, body) => { res.writeHead(code, { "content-type": "application/json" }); res.end(JSON.stringify(body)); };

  if (url.pathname === "/stats") return json(200, stats);
  if (url.pathname === "/reset") {
    Object.keys(stats).forEach((k) => (stats[k] = 0));
    validAccess = new Set(); refreshCurrent = "r0"; refreshPrev = new Set(); n = 0;
    return json(200, { ok: true });
  }
  if (url.pathname === "/token" && req.method === "POST") {
    let body = ""; for await (const c of req) body += c;
    stats.refreshes++;
    await new Promise((r) => setTimeout(r, Number(url.searchParams.get("ms") ?? 150)));
    if (body !== refreshCurrent) { stats.refresh_reuse++; return json(400, { error: "invalid_grant" }); }
    refreshPrev.add(refreshCurrent);
    n++;
    refreshCurrent = `r${n}`;
    const access = `a-${n}`;
    validAccess.add(access);
    return json(200, { access_token: access, refresh_token: refreshCurrent, expires_in: 300 });
  }
  if (url.pathname === "/tool") {
    const t = (req.headers.authorization ?? "").replace(/^Bearer /, "");
    if (validAccess.has(t)) { stats.tool_calls++; return json(200, { ok: true }); }
    stats.tool_401++;
    return json(401, { error: "invalid_token" });
  }
  if (url.pathname === "/delay") {
    stats.delay_inflight++; stats.delay_max_inflight = Math.max(stats.delay_max_inflight, stats.delay_inflight);
    await new Promise((r) => setTimeout(r, Number(url.searchParams.get("ms") ?? 100)));
    stats.delay_inflight--;
    return json(200, { ok: true });
  }
  if (url.pathname === "/big") {
    const bytes = Number(url.searchParams.get("mb") ?? 1) * 1024 * 1024;
    res.writeHead(200, { "content-type": "application/json" });
    res.write('{"items":[');
    const item = JSON.stringify({ id: 0, text: "x".repeat(900) });
    let sent = 0, i = 0;
    while (sent < bytes) {
      const chunk = (i ? "," : "") + item.replace('"id":0', `"id":${i}`);
      if (!res.write(chunk)) await new Promise((r) => res.once("drain", r));
      sent += chunk.length; i++;
    }
    res.end("]}");
    return;
  }
  if (url.pathname === "/sse") {
    const events = Number(url.searchParams.get("events") ?? 5);
    const delay = Number(url.searchParams.get("delay") ?? 500);
    stats.sse_open++;
    res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-store", "x-accel-buffering": "no" });
    let closed = false, sent = 0;
    req.on("close", () => { if (!closed && sent < events) { closed = true; stats.sse_closed_early++; } });
    for (let i = 1; i <= events && !closed; i++) {
      res.write(`event: message\ndata: ${JSON.stringify({ i, t: Date.now() })}\n\n`);
      sent = i;
      await new Promise((r) => setTimeout(r, delay));
    }
    if (!closed) { stats.sse_completed++; res.end(); }
    return;
  }
  json(404, { error: "not_found" });
});
server.listen(PORT, "127.0.0.1", () => console.log(`fake upstream on ${PORT}`));
