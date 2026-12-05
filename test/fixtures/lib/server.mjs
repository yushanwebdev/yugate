// What every Node fixture shares: a loopback data server that records every request, and a second
// loopback control server (never mapped to the gateway) for records, holds, faults and barriers.
/* global AbortController, Request, Response, Headers, setTimeout, clearTimeout */
import { Buffer } from "node:buffer";
import { appendFileSync } from "node:fs";
import { createServer } from "node:http";
import { createServer as createTlsServer } from "node:https";
import { URL, URLSearchParams } from "node:url";

export const json = (body, status = 200, headers = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
export const empty = (status, headers = {}) => new Response(null, { status, headers });

function parseRpc(body) {
  try {
    const message = JSON.parse(body);
    if (typeof message?.method !== "string") return undefined;
    return { method: message.method, name: message.params?.name };
  } catch {
    return undefined;
  }
}

/** Every key given in `match` must be equal; `path` may end in `*`. */
export function matches(match = {}, entry) {
  return Object.entries(match).every(([key, want]) => {
    if (key === "path" && want.endsWith("*")) return entry.path.startsWith(want.slice(0, -1));
    if (key === "rpcMethod") return entry.rpc?.method === want;
    if (key === "tool") return entry.rpc?.method === "tools/call" && entry.rpc.name === want;
    if (key === "grantType") return new URLSearchParams(entry.body).get("grant_type") === want;
    if (key === "method" || key === "path") return entry[key] === want;
    return false;
  });
}

/** Waiters on a count that only grows, with a timeout so a broken test fails instead of hanging. */
function counter() {
  let count = 0;
  const waiters = new Set();
  return {
    get count() {
      return count;
    },
    add() {
      count++;
      for (const waiter of waiters) waiter();
    },
    wait(n, timeoutMs) {
      return new Promise((resolve) => {
        const check = () => {
          if (count < n) return;
          clearTimeout(timer);
          waiters.delete(check);
          resolve(true);
        };
        const timer = setTimeout(() => {
          waiters.delete(check);
          resolve(false);
        }, timeoutMs);
        waiters.add(check);
        check();
      });
    },
  };
}

function gates() {
  const holds = new Map();
  const barriers = new Map();
  let faults = [];
  let nextId = 1;

  const barrier = (name) => {
    if (!barriers.has(name)) barriers.set(name, { arrived: counter(), open: false, release: [] });
    return barriers.get(name);
  };
  const releaseHold = (id, n) => {
    const hold = holds.get(id);
    if (!hold) return 0;
    const released = hold.waiting.splice(0, n ?? hold.waiting.length);
    for (const resume of released) resume();
    if (n === undefined) holds.delete(id);
    return released.length;
  };

  return {
    barrier,
    releaseHold,
    /** Waits until the named barrier is released. A released barrier stays open until reset. */
    pass(name) {
      const gate = barrier(name);
      gate.arrived.add();
      return gate.open ? Promise.resolve() : new Promise((resolve) => gate.release.push(resolve));
    },
    releaseBarrier(name) {
      const gate = barrier(name);
      gate.open = true;
      for (const resume of gate.release.splice(0)) resume();
    },
    addHold({ match = {}, at = "response", count = Infinity }) {
      const id = String(nextId++);
      holds.set(id, { match, at, remaining: count, arrived: counter(), waiting: [] });
      return id;
    },
    hold: (id) => holds.get(id),
    async holdAt(at, entry) {
      for (const hold of holds.values()) {
        if (hold.at !== at || hold.remaining < 1 || !matches(hold.match, entry)) continue;
        hold.remaining--;
        await new Promise((resume) => {
          hold.waiting.push(resume);
          hold.arrived.add();
        });
      }
    },
    addFault({ match = {}, status = 500, headers = {}, body = "", count = Infinity }) {
      faults.push({ match, status, headers, body, remaining: count });
    },
    fault(entry) {
      const found = faults.find((f) => f.remaining > 0 && matches(f.match, entry));
      if (!found) return undefined;
      found.remaining--;
      const body = typeof found.body === "string" ? found.body : JSON.stringify(found.body);
      return new Response([204, 304].includes(found.status) ? null : body, { status: found.status, headers: found.headers });
    },
    clearFaults() {
      faults = [];
    },
    releaseAll() {
      for (const id of [...holds.keys()]) releaseHold(id);
      for (const name of barriers.keys()) this.releaseBarrier(name);
    },
    reset() {
      this.releaseAll();
      barriers.clear();
      faults = [];
    },
  };
}

async function readBody(incoming) {
  const chunks = [];
  for await (const chunk of incoming) chunks.push(chunk);
  return Buffer.concat(chunks).toString("utf8");
}

async function send(response, outgoing) {
  outgoing.writeHead(response.status, Object.fromEntries(response.headers));
  if (!response.body) return void outgoing.end();
  outgoing.flushHeaders();
  const reader = response.body.getReader();
  outgoing.on("close", () => void reader.cancel().catch(() => {}));
  for (let next = await reader.read(); !next.done; next = await reader.read()) outgoing.write(next.value);
  outgoing.end();
}

const listen = (server, port) =>
  new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => resolve(server.address().port));
  });
const close = (server) =>
  new Promise((resolve) => {
    server.closeAllConnections();
    server.close(() => resolve());
  });

/**
 * `handle(request, { entry, gates })` answers the data port. `control(request, url, body)` adds the
 * fixture's own control routes and returns undefined for others. `recordFile` gets one JSON line per
 * request, written on arrival. `tls` (`{ key, cert }`) adds an HTTPS listener with the same handler.
 */
export async function startFixture({ name, handle, control, onReset, recordFile, port = 0, tls }) {
  const records = [];
  const arrived = counter();
  const gate = gates();
  let seq = 0;

  async function serve(incoming, outgoing) {
    const url = new URL(incoming.url, "http://127.0.0.1");
    const body = await readBody(incoming);
    const entry = {
      fixture: name,
      seq: ++seq,
      time: new Date().toISOString(),
      method: incoming.method,
      path: url.pathname,
      query: url.search,
      headers: { ...incoming.headers },
      body,
      rpc: parseRpc(body),
    };
    records.push(entry);
    if (recordFile) appendFileSync(recordFile, `${JSON.stringify(entry)}\n`);
    arrived.add();

    await gate.holdAt("request", entry);
    const abort = new AbortController();
    outgoing.on("close", () => abort.abort());
    const headers = new Headers();
    for (let i = 0; i < incoming.rawHeaders.length; i += 2) headers.append(incoming.rawHeaders[i], incoming.rawHeaders[i + 1]);
    const request = new Request(url, {
      method: incoming.method,
      headers,
      body: ["GET", "HEAD"].includes(incoming.method) ? undefined : body,
      signal: abort.signal,
    });
    const response = gate.fault(entry) ?? (await handle(request, { entry, gates: gate, url }));
    entry.status = response.status;
    await gate.holdAt("response", entry);
    if (outgoing.destroyed) return;
    await send(response, outgoing);
  }

  async function controlRoute(request, url, body) {
    const [, root, id, action] = url.pathname.split("/");
    const route = `${request.method} ${root}`;
    const n = Number(url.searchParams.get("n") ?? 1);
    const timeoutMs = Number(url.searchParams.get("timeoutMs") ?? 5000);
    if (route === "GET requests") {
      const since = Number(url.searchParams.get("since") ?? 0);
      if (id === "wait") await arrived.wait(since + n, timeoutMs);
      return json({ requests: records.filter((r) => r.seq > since) });
    }
    if (route === "DELETE requests") {
      records.splice(0);
      return empty(204);
    }
    if (route === "POST holds" && !id) return json({ id: gate.addHold(body) }, 201);
    if (root === "holds" && id) {
      const hold = gate.hold(id);
      if (!hold) return json({ error: "no such hold" }, 404);
      if (route === "POST holds" && action === "release") return json({ released: gate.releaseHold(id, body.n) });
      const reached = action === "wait" ? await hold.arrived.wait(n, timeoutMs) : true;
      return json({ arrived: hold.arrived.count, waiting: hold.waiting.length }, reached ? 200 : 408);
    }
    if (route === "DELETE holds") {
      gate.releaseAll();
      return empty(204);
    }
    if (route === "POST faults") {
      gate.addFault(body);
      return empty(204);
    }
    if (route === "DELETE faults") {
      gate.clearFaults();
      return empty(204);
    }
    if (root === "barriers" && id) {
      if (action === "release") {
      gate.releaseBarrier(id);
      return empty(204);
    }
      const reached = await gate.barrier(id).arrived.wait(n, timeoutMs);
      return json({ arrived: gate.barrier(id).arrived.count }, reached ? 200 : 408);
    }
    if (route === "POST reset") {
      gate.reset();
      records.splice(0);
      onReset?.();
      return empty(204);
    }
    return (await control?.(request, url, body)) ?? json({ error: "no such control route" }, 404);
  }

  const handler = (incoming, outgoing) =>
    void serve(incoming, outgoing).catch((error) => {
      process.stderr.write(`${name}: ${error.stack}\n`);
      if (!outgoing.headersSent) outgoing.writeHead(500);
      outgoing.end();
    });
  const data = createServer(handler);
  const secure = tls && createTlsServer(tls, handler);
  const admin = createServer((incoming, outgoing) => {
    void (async () => {
      const url = new URL(incoming.url, "http://127.0.0.1");
      const text = await readBody(incoming);
      const request = new Request(url, { method: incoming.method });
      await send(await controlRoute(request, url, text ? JSON.parse(text) : {}), outgoing);
    })().catch((error) => {
      process.stderr.write(`${name} control: ${error.stack}\n`);
      if (!outgoing.headersSent) outgoing.writeHead(500);
      outgoing.end();
    });
  });

  const dataPort = await listen(data, port);
  const controlPort = await listen(admin, 0);
  const tlsPort = secure ? await listen(secure, 0) : undefined;
  return {
    name,
    port: dataPort,
    url: `http://127.0.0.1:${dataPort}`,
    control: `http://127.0.0.1:${controlPort}`,
    tlsPort,
    async close() {
      gate.releaseAll();
      await Promise.all([data, admin, secure].filter(Boolean).map(close));
    },
  };
}
