// Edge admission (ADR-0010): what the Worker answers without waking the object.
import { env } from "cloudflare:workers";
import { SELF } from "cloudflare:test";
import { beforeEach, describe, expect, it } from "vitest";
import type { Env } from "../src/env";
import worker from "../src/worker";
import { ISSUER, UNKNOWN_TOKEN, inGateway } from "./helpers";

const CHALLENGE = `Bearer realm="OAuth", resource_metadata="${ISSUER}/.well-known/oauth-protected-resource/mcp", scope="mcp"`;
const ENDPOINTS: [string, string][] = [
  ["POST", "/mcp"],
  ["GET", "/authorize"],
  ["POST", "/token"],
  ["POST", "/register"],
  ["GET", "/.well-known/oauth-authorization-server"],
  ["GET", "/.well-known/oauth-protected-resource/mcp"],
];

/** An env whose object records every wake-up, so "never reaches the object" is observed. */
function spyEnv(extra: Partial<Env> = {}) {
  const forwarded: Request[] = [];
  const namespace = {
    idFromName: (name: string) => name,
    get: () => ({
      fetch: async (request: Request) => {
        forwarded.push(request);
        return new Response("from object");
      },
    }),
  } as unknown as Env["GATEWAY"];
  return { forwarded, env: { YUGATE_ISSUER: ISSUER, GATEWAY: namespace, ...extra } as Env };
}

const send = (spy: ReturnType<typeof spyEnv>, path: string, init: RequestInit = {}) =>
  worker.fetch(new Request(ISSUER + path, init), spy.env);

let spy: ReturnType<typeof spyEnv>;
beforeEach(() => {
  spy = spyEnv();
});

describe("edge admission", () => {
  it("[edge-401] answers POST /mcp without a token with the challenge, and the object's counter stays 0", async () => {
    const response = await SELF.fetch(`${ISSUER}/mcp`, { method: "POST", body: "{}" });
    expect(response.status).toBe(401);
    expect(response.headers.get("WWW-Authenticate")).toBe(CHALLENGE);
    expect(await inGateway("owner", (instance) => instance.requestCount)).toBe(0);
  });

  it("[edge-bearer] refuses a missing, malformed or query-string token at the Worker", async () => {
    const cases: [string, string | undefined][] = [
      ["/mcp", undefined],
      ["/mcp", "Basic abc"],
      ["/mcp", "Bearer abc"],
      ["/mcp", "Bearer admin:aaaaaaaaaaaaaaaa:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],
      ["/mcp", `Bearer ${UNKNOWN_TOKEN}x`],
      ["/mcp", `Bearer ${UNKNOWN_TOKEN}, Bearer x`],
      [`/mcp?access_token=${UNKNOWN_TOKEN}`, undefined],
    ];
    for (const [path, authorization] of cases) {
      const response = await send(spy, path, {
        method: "POST",
        headers: authorization ? { Authorization: authorization } : {},
        body: "{}",
      });
      expect([path, authorization, response.status]).toEqual([path, authorization, 401]);
      expect(response.headers.get("WWW-Authenticate")).toContain("resource_metadata=");
    }
    expect(spy.forwarded).toEqual([]);
  });

  it("[edge-forward] forwards a well-shaped token to the object with its body intact", async () => {
    const response = await send(spy, "/mcp", {
      method: "POST",
      headers: { Authorization: `Bearer ${UNKNOWN_TOKEN}` },
      body: '{"x":1}',
    });
    expect(await response.text()).toBe("from object");
    expect(await spy.forwarded[0]?.text()).toBe('{"x":1}');
  });

  it("[edge-library-401] the library refuses an unknown well-shaped token with 401 in the object", async () => {
    const response = await SELF.fetch(`${ISSUER}/mcp`, {
      method: "POST",
      headers: { Authorization: `Bearer ${UNKNOWN_TOKEN}` },
      body: "{}",
    });
    expect(response.status).toBe(401);
    expect(response.headers.get("WWW-Authenticate")).toContain('error="invalid_token"');
  });

  it("[edge-challenge-parity] sends the same 401 challenge as the library", async () => {
    // The object, called directly, has no edge in front: these challenges are the library's own.
    const ask = (authorization?: string) =>
      inGateway(crypto.randomUUID(), async (instance) => {
        const headers: Record<string, string> = authorization ? { Authorization: authorization } : {};
        const response = await instance.fetch(new Request(`${ISSUER}/mcp`, { method: "POST", headers }));
        return response.headers.get("WWW-Authenticate") ?? "";
      });
    const own = async (authorization?: string) => {
      const headers: Record<string, string> = authorization ? { Authorization: authorization } : {};
      return (await send(spy, "/mcp", { method: "POST", headers })).headers.get("WWW-Authenticate");
    };
    expect(await own()).toBe(await ask());
    const withoutDescription = (value: string) => value.replace(/, error_description="[^"]*"/, "");
    expect(await own("Bearer abc")).toBe(withoutDescription(await ask(`Bearer ${UNKNOWN_TOKEN}`)));
  });

  it("[edge-object-host-origin] the object itself refuses a foreign Host or Origin", async () => {
    const statuses = await inGateway(crypto.randomUUID(), async (instance) => {
      const requests = [
        new Request(`${ISSUER}/register`, { method: "POST", headers: { Origin: "https://evil.test" } }),
        new Request("https://evil.test/register", { method: "POST" }),
      ];
      return Promise.all(requests.map(async (r) => (await instance.fetch(r)).status));
    });
    expect(statuses).toEqual([403, 403]);
  });

  it("[edge-host-origin] answers 403 for a foreign Host or Origin on every endpoint", async () => {
    const foreign: [string, Record<string, string>][] = [
      [ISSUER, { Origin: "https://evil.test" }],
      [ISSUER, { Origin: "null" }],
      [ISSUER, { Origin: "http://gate.test" }],
      [ISSUER, { Host: "evil.test" }],
      [ISSUER, { Host: "gate.test:8443" }],
      ["https://evil.test", {}],
    ];
    for (const [method, path] of ENDPOINTS) {
      for (const [origin, headers] of foreign) {
        const response = await worker.fetch(new Request(origin + path, { method, headers }), spy.env);
        expect([method, origin, path, headers, response.status]).toEqual([method, origin, path, headers, 403]);
      }
    }
    expect(spy.forwarded).toEqual([]);
  });

  it("[edge-host-origin-e2e] answers 403 on /mcp, /token and /register through the running Worker", async () => {
    for (const path of ["/mcp", "/token", "/register"]) {
      const response = await SELF.fetch(ISSUER + path, { method: "POST", headers: { Origin: "https://evil.test" } });
      expect([path, response.status]).toEqual([path, 403]);
    }
  });

  it("[edge-own-origin] accepts its own Origin and Host, also with the default port", async () => {
    for (const headers of [{ Origin: ISSUER }, { Host: "gate.test" }, { Host: "GATE.test:443" }] as Record<string, string>[]) {
      const response = await send(spy, "/token", { method: "POST", headers, body: "a=1" });
      expect([headers, response.status]).toEqual([headers, 200]);
    }
  });

  it("[edge-allowlist] answers 404 for an unknown path and 405 for an unknown method", async () => {
    for (const path of ["/", "/mcp/", "/mcpx", "/admin", "/favicon.ico", "/.well-known/openid-configuration"]) {
      expect([path, (await send(spy, path)).status]).toEqual([path, 404]);
    }
    const wrong: [string, string, string][] = [
      ["GET", "/mcp", "POST"],
      ["DELETE", "/mcp", "POST"],
      ["OPTIONS", "/mcp", "POST"],
      ["GET", "/token", "POST"],
      ["GET", "/register", "POST"],
      ["POST", "/authorize", "GET"],
      ["POST", "/.well-known/oauth-authorization-server", "GET, HEAD"],
    ];
    for (const [method, path, allow] of wrong) {
      const response = await send(spy, path, { method });
      expect([method, path, response.status, response.headers.get("Allow")]).toEqual([method, path, 405, allow]);
    }
    expect(spy.forwarded).toEqual([]);
  });

  it("[edge-body-cap] answers 413 over 1 MB at /mcp and 16 KB elsewhere, with or without Content-Length", async () => {
    const stream = (size: number) =>
      new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new Uint8Array(size));
          controller.close();
        },
      });
    const authorization = { Authorization: `Bearer ${UNKNOWN_TOKEN}` };
    const caps: [string, number][] = [["/mcp", 1024 * 1024], ["/token", 16 * 1024], ["/register", 16 * 1024]];
    for (const [path, cap] of caps) {
      for (const body of [() => new Uint8Array(cap + 1), () => stream(cap + 1)]) {
        const response = await send(spy, path, { method: "POST", headers: authorization, body: body() });
        expect([path, response.status]).toEqual([path, 413]);
      }
    }
    expect(spy.forwarded).toEqual([]);
    for (const [path, cap] of caps) {
      const response = await send(spy, path, { method: "POST", headers: authorization, body: new Uint8Array(cap) });
      expect([path, response.status]).toEqual([path, 200]);
    }
  });

  it("[edge-rate-limit] answers 429 with Retry-After per client IP on the limited routes only", async () => {
    const keys: string[] = [];
    const deny: RateLimit = { limit: async ({ key }) => (keys.push(key), { success: false }) };
    const limited = spyEnv({ RL_ANON: deny, RL_TOKEN: deny });
    const headers = { "CF-Connecting-IP": "203.0.113.7" };
    for (const [method, path] of [["GET", "/authorize"], ["POST", "/register"], ["POST", "/token"]] as const) {
      const response = await send(limited, path, { method, headers });
      expect([path, response.status, response.headers.get("Retry-After")]).toEqual([path, 429, "60"]);
    }
    expect(limited.forwarded).toEqual([]);
    expect(keys).toEqual(["/authorize|203.0.113.7", "/register|203.0.113.7", "/token|203.0.113.7"]);
    expect((await send(limited, "/.well-known/oauth-authorization-server")).status).toBe(200);
  });

  it("[edge-rate-limit-bound] the configured binding limits /register without waking the object", async () => {
    expect(env.RL_ANON).toBeDefined();
    const headers = { Origin: ISSUER, "CF-Connecting-IP": "198.51.100.9", "Content-Type": "application/json" };
    // The window is fixed, so allow for one rollover before the first refusal.
    let sent = 0;
    let response: Response;
    do {
      response = await SELF.fetch(`${ISSUER}/register`, { method: "POST", headers, body: "x" });
      sent++;
    } while (response.status !== 429 && sent < 45);
    expect(response.status).toBe(429);
    expect(response.headers.get("Retry-After")).toBe("60");
    expect(sent).toBeGreaterThan(20);
  });

  it("[edge-issuer-config] answers 500 to everything when the issuer is missing or not a safe origin", async () => {
    for (const issuer of [undefined, "http://gate.test", "https://gate.test/", "https://gate.test/x", "nonsense"]) {
      const broken = spyEnv({ YUGATE_ISSUER: issuer });
      const response = await send(broken, "/.well-known/oauth-authorization-server");
      expect([issuer, response.status]).toEqual([issuer, 500]);
      expect(broken.forwarded).toEqual([]);
    }
  });
});
