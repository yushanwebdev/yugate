// Every fixture at once, with the gateway variables that reach them.
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { startCimdfix } from "../cimdfix.mjs";
import { startDohfix } from "../dohfix.mjs";
import { startElsewhere } from "../elsewhere.mjs";
import { startKeyfix } from "../keyfix.mjs";
import { startOauthfix } from "../oauthfix.mjs";
import { makeCanaries } from "./canaries.mjs";
import { startReference } from "./reference.mjs";
import { throwawayTls } from "./tls.mjs";

function optionalTls(host) {
  try {
    return throwawayTls(host);
  } catch {
    return undefined; // No openssl: no HTTPS listener for a browser.
  }
}

/** `recordDir` receives `<fixture>.jsonl` per recording fixture. */
export async function startFixtures({ recordDir } = {}) {
  if (recordDir) mkdirSync(recordDir, { recursive: true });
  const canaries = makeCanaries();
  const options = (name) => ({ canaries, recordFile: recordDir && join(recordDir, `${name}.jsonl`) });
  const started = await Promise.all([
    startOauthfix({ ...options("oauthfix"), tls: optionalTls("oauthfix.test") }),
    startKeyfix(options("keyfix")),
    startCimdfix(options("cimdfix")),
    startElsewhere(options("elsewhere")),
    startReference(),
    startDohfix(options("dohfix")),
  ]);
  const fixtures = Object.fromEntries(started.map((f) => [f.name, f]));
  const origins = { oauthfix: "oauthfix", keyfix: "keyfix", cimd: "cimdfix", elsewhere: "elsewhere", conf: "conf" };
  return {
    fixtures,
    canaries,
    env: {
      YUGATE_DEV_ORIGINS: JSON.stringify(
        Object.fromEntries(Object.entries(origins).map(([host, name]) => [`https://${host}.test`, fixtures[name].url])),
      ),
      YUGATE_DEV_DOH_URL: `${fixtures.dohfix.url}/dns-query`,
    },
    close: () => Promise.all(started.map((f) => f.close())),
  };
}
