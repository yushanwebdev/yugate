// Secrets made anew each run, for the secret scan (001 Signal 5). Each holds characters that differ
// once encoded. The account canaries stay within the Bearer token alphabet; the API key also has
// `"` and `\`, so its JSON-escaped form differs from the raw one.
import { randomBytes } from "node:crypto";

const random = (bytes = 18) => randomBytes(bytes).toString("hex");

export function makeCanaries() {
  return {
    workAccount: `canary-work~+/${random()}`,
    personalAccount: `canary-personal~+/${random()}`,
    keyfixKey: `canary-key+/="\\${random()}`,
    preRegisteredClient: { client_id: `oauthfix-pre-${random(6)}`, client_secret: `canary-client~+/${random()}` },
  };
}
