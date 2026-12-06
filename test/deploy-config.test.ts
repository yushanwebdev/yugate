// Plan step 11: what `wrangler deploy` is given. A deployed Worker with a second hostname, or an issuer that is
// not its hostname, would refuse every request or serve a hostname it should not.
import { describe, expect, it } from "vitest";
import raw from "../wrangler.jsonc?raw";

/** wrangler.jsonc without comments (a `//` inside a string, such as a URL, is kept). */
function parse(text: string): Record<string, unknown> {
  const withoutComments = text.replace(/"(?:[^"\\]|\\.)*"|\/\/[^\n]*/g, (match) => (match.startsWith('"') ? match : ""));
  return JSON.parse(withoutComments.replace(/,(\s*[}\]])/g, "$1")) as Record<string, unknown>;
}
const config = parse(raw);

describe("deploy configuration", () => {
  it("[deploy-config-issuer-is-route] the issuer is the one custom domain the Worker is served on", () => {
    const routes = config.routes as { pattern: string; custom_domain?: boolean }[];
    expect(routes).toHaveLength(1);
    expect(routes[0]?.custom_domain).toBe(true);
    expect(routes[0]?.pattern).toMatch(/^[a-z0-9.-]+$/);
    expect((config.vars as Record<string, string>).YUGATE_ISSUER).toBe(`https://${routes[0]?.pattern}`);
  });

  it("[deploy-config-one-hostname] workers.dev and preview URLs are off", () => {
    expect(config.workers_dev).toBe(false);
    expect(config.preview_urls).toBe(false);
  });

  it("[deploy-config-secrets] the key-encryption key is required, the setup secret is not", () => {
    expect((config.secrets as { required: string[] }).required).toEqual(["YUGATE_KEK_K1"]);
    expect(Object.keys(config.vars as object)).not.toContain("YUGATE_SETUP_SECRET");
  });

  it("[deploy-config-rate-limits] the rate limit namespaces are the ones confirmed at deploy", () => {
    const limits = config.ratelimits as { name: string; namespace_id: string }[];
    expect(limits.map((l) => [l.name, l.namespace_id])).toEqual([["RL_ANON", "1001"], ["RL_TOKEN", "1002"]]);
  });
});
