// DNS-over-HTTPS plus two origins for check-001's egress stage. Node, loopback only.
// Usage: node live-stubs.mjs <ports file> <log file>
import { appendFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";

const [portsFile, logFile] = process.argv.slice(2);
const ADDRESSES = { "cimd.test": "93.184.216.34", "elsewhere.test": "93.184.216.34", "private.test": "10.0.0.1" };
const REDIRECTS = { "/redirect.json": "https://elsewhere.test/moved", "/to-private.json": "https://private.test/x" };
const record = (entry) => appendFileSync(logFile, `${JSON.stringify(entry)}\n`);

function doh(request, response) {
  const url = new URL(request.url, "http://127.0.0.1");
  const name = url.searchParams.get("name");
  const address = url.searchParams.get("type") === "A" ? ADDRESSES[name] : undefined;
  record({ server: "doh", name });
  response.writeHead(200, { "Content-Type": "application/dns-json" });
  response.end(JSON.stringify({ Status: 0, TC: false, Answer: address ? [{ name, type: 1, TTL: 60, data: address }] : [] }));
}

const origin = (server) => (request, response) => {
  record({ server, path: request.url, credentials: !!(request.headers.authorization || request.headers.cookie) });
  const location = REDIRECTS[request.url];
  response.writeHead(location ? 307 : 404, location ? { Location: location } : {});
  response.end();
};

const ports = {};
for (const [name, handler] of [["doh", doh], ["cimd", origin("cimd")], ["elsewhere", origin("elsewhere")]]) {
  const server = createServer(handler);
  server.listen(0, "127.0.0.1", () => {
    ports[name] = server.address().port;
    if (Object.keys(ports).length === 3) writeFileSync(portsFile, `${ports.doh} ${ports.cimd} ${ports.elsewhere}\n`);
  });
}
