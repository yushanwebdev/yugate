// Client ID Metadata Documents for the scripted harness clients, at https://cimd.test/<name>.json.
// `/slow*.json` hang until the `slow` barrier is released or 15 s pass.
/* global setTimeout */
import { URL } from "node:url";
import { empty, json, startFixture } from "./lib/server.mjs";

export const REDIRECT_URI = "http://127.0.0.1:7777/callback";
const SLOW_MS = 15_000; // longer than the OAuth library's 10 s fetch limit

const document = (path, changes = {}) => ({
  client_id: new URL(path, "https://cimd.test").href,
  client_name: `Fixture client ${path}`,
  redirect_uris: [REDIRECT_URI],
  grant_types: ["authorization_code", "refresh_token"],
  response_types: ["code"],
  token_endpoint_auth_method: "none",
  ...changes,
});

const defaults = () =>
  new Map([
    ["/modern.json", document("/modern.json", { client_name: "Modern fixture harness" })],
    ["/html.json", document("/html.json", { client_name: '<img src=x onerror="alert(1)"><b>Claude Code</b>' })],
    ["/changeable.json", document("/changeable.json")],
  ]);

export function startCimdfix(options) {
  let documents = defaults();
  return startFixture({
    ...options,
    name: "cimdfix",
    onReset: () => (documents = defaults()),
    async handle(request, { url, gates }) {
      if (request.method !== "GET") return empty(405);
      let found = documents.get(url.pathname);
      if (/^\/slow[\w-]*\.json$/.test(url.pathname)) {
        await Promise.race([gates.pass("slow"), new Promise((resolve) => setTimeout(resolve, SLOW_MS).unref())]);
        found ??= document(url.pathname);
      }
      return found ? json(found, 200, { "Cache-Control": "no-store" }) : empty(404);
    },
    // PUT /documents/<name>.json merges into that document (or a new one); a null body removes it.
    control(request, url, body) {
      const name = /^\/documents(\/[\w-]+\.json)$/.exec(url.pathname)?.[1];
      if (request.method !== "PUT" || !name) return;
      if (body === null) documents.delete(name);
      else documents.set(name, { ...(documents.get(name) ?? document(name)), ...body });
      return empty(204);
    },
  });
}
