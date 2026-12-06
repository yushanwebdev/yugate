// Plan step 11: what `wrangler deploy` is given. A deployed Worker with a second hostname, or an issuer that is
// not its hostname, would refuse every request or serve a hostname it should not.
import { describe, expect, it } from "vitest";
import raw from "../wrangler.jsonc?raw";
import packageJson from "../package.json";

/** wrangler.jsonc without comments (a `//` inside a string, such as a URL, is kept). */
function parse(text: string): Record<string, unknown> {
  const withoutComments = text.replace(/"(?:[^"\\]|\\.)*"|\/\/[^\n]*/g, (match) => (match.startsWith('"') ? match : ""));
  return JSON.parse(withoutComments.replace(/,(\s*[}\]])/g, "$1")) as Record<string, unknown>;
}
const config = parse(raw);

describe("deploy configuration", () => {
  it("[deploy-config-issuer-is-route] `npm run deploy` serves one custom domain and sets the issuer to it", () => {
    const script = (packageJson.scripts as Record<string, string>).deploy ?? "";
    const domains = [...script.matchAll(/--domains?[ =](\S+)/g)].map((m) => m[1]);
    expect(domains).toHaveLength(1);
    expect(domains[0]).toMatch(/^[a-z0-9.-]+$/);
    const issuers = [...script.matchAll(/--var YUGATE_ISSUER:(\S+)/g)].map((m) => m[1]);
    expect(issuers).toEqual([`https://${domains[0]}`]);
  });

  it("[deploy-config-local-host] wrangler.jsonc sets no route or issuer: a route would make `wrangler dev` answer under it", () => {
    expect(config.routes).toBeUndefined();
    expect(config.route).toBeUndefined();
    expect(config.vars).toBeUndefined();
  });

  it("[deploy-config-one-hostname] workers.dev and preview URLs are off", () => {
    expect(config.workers_dev).toBe(false);
    expect(config.preview_urls).toBe(false);
  });

  it("[deploy-config-secrets] the key-encryption key is required, the setup secret is not", () => {
    expect((config.secrets as { required: string[] }).required).toEqual(["YUGATE_KEK_K1"]);
  });

  it("[deploy-config-rate-limits] the rate limit namespaces are the ones confirmed at deploy", () => {
    const limits = config.ratelimits as { name: string; namespace_id: string }[];
    expect(limits.map((l) => [l.name, l.namespace_id])).toEqual([["RL_ANON", "1001"], ["RL_TOKEN", "1002"]]);
  });
});
