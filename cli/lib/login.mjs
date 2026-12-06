// The loopback sign-in (ADR-0002): listen on 127.0.0.1 first, then ask the browser for a passkey,
// and redeem the one-time code it brings back with the PKCE verifier only this process holds.
/* global setTimeout, clearTimeout, URL, URLSearchParams */
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import process from "node:process";
import { CliError } from "./error.mjs";
import { gatewayOrigin, send } from "./gateway.mjs";
import { prepareSession, readSession, writeSession } from "./session.mjs";

const WAIT_MS = 5 * 60_000;
const CALLBACK = "/callback";

const random = () => randomBytes(32).toString("base64url");

/** Resolves with the code of the first callback carrying our `state`; everything else is ignored. */
function listen(state) {
  let received;
  const code = new Promise((resolve) => (received = resolve));
  const server = createServer((request, response) => {
    const url = new URL(request.url, "http://127.0.0.1");
    const own = request.headers.host === `127.0.0.1:${server.address()?.port}`;
    const headers = {
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "Content-Type": "text/plain; charset=utf-8",
      Connection: "close",
    };
    const answer = (status, text) => response.writeHead(status, headers).end(`${text}\n`);
    if (!own || request.method !== "GET" || url.pathname !== CALLBACK) return void answer(404, "Not found.");
    if (url.searchParams.get("state") !== state || !url.searchParams.get("code")) {
      return void answer(400, "Not the sign-in this command is waiting for.");
    }
    answer(200, "Signed in. Return to the terminal.");
    received(url.searchParams.get("code"));
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve({ server, code, port: server.address().port }));
  });
}

/** Without a shell, so nothing in the URL is interpreted. Failing is fine: the URL is printed. */
export function openBrowser(url) {
  const opener = { darwin: "open", linux: "xdg-open" }[process.platform];
  if (!opener) return;
  spawn(opener, [url], { stdio: "ignore", detached: true })
    .on("error", () => {})
    .unref();
}

export async function login(options) {
  prepareSession();
  const named = options.url || process.env.YUGATE_URL || readSession()?.gateway;
  if (!named) throw new CliError("Which gateway? Run: yugate login --url https://<your gateway>");
  const gateway = gatewayOrigin(named);
  const verifier = random();
  const state = random();
  const { server, code, port } = await listen(state);
  let timer;
  try {
    const url = new URL("/cli/login", gateway);
    url.search = new URLSearchParams({
      port: String(port),
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
      state,
    }).toString();
    process.stdout.write(`Sign in with your passkey. The page must show 127.0.0.1:${port}.\n${url.href}\n`);
    if (!options["no-browser"]) openBrowser(url.href);
    const timeout = new Promise((_resolve, reject) => {
      timer = setTimeout(() => reject(new CliError("No sign-in within 5 minutes.")), WAIT_MS);
    });
    const received = await Promise.race([code, timeout]);
    const answer = await send(gateway, "/cli/token", { body: { code: received, code_verifier: verifier } });
    if (answer.status !== 200) throw new CliError("The gateway refused the sign-in. Run yugate login again.");
    writeSession({ gateway, session: answer.body.session });
    process.stdout.write(`Signed in to ${gateway}.\n`);
  } finally {
    clearTimeout(timer);
    server.close();
    server.closeAllConnections();
  }
}
