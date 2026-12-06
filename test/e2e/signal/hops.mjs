// `fetch` that records every hop of a redirect chain for the secret scan, and still behaves as the caller asked.
// The hook the command line is run with (capture-fetch.mjs) and the scripts of the signal run (`gw()`) both use it:
// each hop is requested with `redirect: "manual"` here, recorded, and then the caller's own policy is applied, so a
// `Location` header is scanned even when the caller's fetch would have thrown ("error") or shown only the last
// response ("follow"). The command line itself is not edited.
/* global Request, Headers */

const MAX_HOPS = 20;
const headerLines = (headers) => [...headers].map(([name, value]) => `${name}: ${value}`).join("\n");

/**
 * `real` is the fetch to wrap; `record({ method, path, status, text, headers })` is called once per response, in order.
 * Returns the response the caller would have got (the last one, for "follow"), or throws what an undici `fetch`
 * throws for a refused redirect.
 */
export async function fetchRecording(real, input, init, record) {
  const policy = init?.redirect ?? (input instanceof Request ? input.redirect : "follow");
  let url = new URL(input instanceof Request ? input.url : String(input));
  let method = init?.method ?? (input instanceof Request ? input.method : "GET");
  let body = init?.body;
  const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
  for (let hop = 0; ; hop++) {
    const response = await real(url, { ...init, method, body, headers, redirect: "manual" });
    const text = await response.clone().text().catch(() => "");
    record({ method, path: url.pathname, status: response.status, text, headers: headerLines(response.headers) });
    const location = response.headers.get("location");
    if (policy === "manual" || ![301, 302, 303, 307, 308].includes(response.status) || location === null) return response;
    if (policy === "error") throw new TypeError("fetch failed", { cause: new Error("unexpected redirect") });
    if (hop + 1 >= MAX_HOPS) throw new TypeError("fetch failed", { cause: new Error("redirect count exceeded") });
    const next = new URL(location, url);
    // As the fetch standard does: a body is dropped when the method turns to GET, and credentials do not cross an origin.
    if (response.status === 303 ? method !== "HEAD" : (response.status === 301 || response.status === 302) && method === "POST") {
      method = "GET";
      body = undefined;
      headers.delete("content-type");
    }
    if (next.origin !== url.origin) for (const name of ["authorization", "cookie", "proxy-authorization"]) headers.delete(name);
    url = next;
  }
}

