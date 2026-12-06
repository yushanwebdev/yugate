// ADR-0013: only allowlisted events and fields reach the log; errors become a generic 500.
import { SELF } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import wranglerConfig from "../wrangler.jsonc?raw";
import { log, sink } from "../src/log/logger";
import type { Env } from "../src/env";
import worker from "../src/worker";
import { ISSUER, inGateway } from "./helpers";

const SECRET = "canary-secret-value";
let lines: string[];
const write = sink.write;
beforeEach(() => {
  lines = [];
  sink.write = (line) => void lines.push(line);
});
afterEach(() => {
  sink.write = write;
});
const parsed = () => lines.map((line) => JSON.parse(line) as Record<string, unknown>);

describe("logger", () => {
  it("[log-allowlist] drops unknown events, unknown fields and values of the wrong shape", async () => {
    await SELF.fetch(`${ISSUER}/.well-known/oauth-authorization-server`);
    lines.length = 0;
    log("request", { method: "POST", route: "/mcp", status: 200, durationMs: 3, token: SECRET });
    log("request", { method: SECRET, route: `/mcp?code=${SECRET}`, status: "x", code: `a ${SECRET}`, errorClass: `E: ${SECRET}` });
    log(SECRET, { status: 1 });
    expect(parsed()).toEqual([
      { event: "request", method: "POST", route: "/mcp", status: 200, durationMs: 3 },
      { event: "request" },
    ]);
  });

  it("[log-console] replaces console.*, so a library's free text is never written", async () => {
    await SELF.fetch(`${ISSUER}/.well-known/oauth-authorization-server`);
    lines.length = 0;
    console.log(SECRET);
    console.info(SECRET);
    console.warn("CIMD failed", SECRET);
    console.error(new Error(SECRET));
    console.debug({ SECRET });
    expect(lines.join("\n")).not.toContain(SECRET);
    expect(parsed().map((l) => [l.event, l.level])).toEqual(
      ["log", "info", "warn", "error", "debug"].map((level) => ["console", level]),
    );
  });

  it("[log-oauth-error] the library's onError logs the code only", async () => {
    const response = await SELF.fetch(`${ISSUER}/token`, {
      method: "POST",
      // The library answers what yugate's own token wrapper leaves to it: this is not a form.
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "192.0.2.1" },
      body: JSON.stringify({ grant_type: "refresh_token", client_id: SECRET, refresh_token: SECRET }),
    });
    expect(response.status).toBeGreaterThanOrEqual(400);
    expect(parsed()).toEqual([{ event: "oauth_error", status: response.status, code: "invalid_request" }]);
  });

  it("[log-boundary-object] an error thrown inside the object yields a generic 500 and one log line", async () => {
    const { status, body } = await inGateway(crypto.randomUUID(), async (instance, state) => {
      state.storage.sql.exec("DROP TABLE grant_meta");
      const response = await instance.fetch(
        new Request(`${ISSUER}/token`, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: `grant_type=refresh_token&client_id=${SECRET}&refresh_token=owner:${"g".repeat(16)}:${"s".repeat(32)}`,
        }),
      );
      return { status: response.status, body: await response.text() };
    });
    expect(status).toBe(500);
    expect(body).toBe('{"error":"server_error"}');
    expect(lines).toHaveLength(1);
    expect(parsed()[0]).toEqual({ event: "error", method: "POST", route: "/token", status: 500, errorClass: "Error" });
    expect(lines[0]).not.toContain(SECRET);
  });

  it("[log-boundary-worker] an error in the Worker yields a generic 500 and one log line", async () => {
    const env = {
      YUGATE_ISSUER: ISSUER,
      GATEWAY: {
        idFromName: () => {
          throw new TypeError(SECRET);
        },
      },
    } as unknown as Env;
    const response = await worker.fetch(new Request(`${ISSUER}/.well-known/oauth-authorization-server`), env);
    expect(response.status).toBe(500);
    expect(await response.text()).toBe('{"error":"server_error"}');
    expect(parsed()).toEqual([
      { event: "error", method: "GET", route: "/.well-known/oauth-authorization-server", status: 500, errorClass: "TypeError" },
    ]);
  });

  it("[log-invocation-off] Workers invocation logs are off", () => {
    const config = JSON.parse(wranglerConfig.replace(/^\s*\/\/.*$/gm, "")) as {
      observability: { logs: { invocation_logs: boolean } };
    };
    expect(config.observability.logs.invocation_logs).toBe(false);
  });
});
