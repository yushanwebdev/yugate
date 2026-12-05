// Both scripts are Text modules (wrangler.jsonc `rules`), so nothing is fetched from elsewhere.
// @ts-expect-error a minified bundle with no types, imported as text
import webauthn from "../../node_modules/@simplewebauthn/browser/dist/bundle/index.umd.min.js";
import passkeys from "./passkeys.client.js";
import { secured } from "./layout";

const script = (source: string) => async () => secured(source, "text/javascript; charset=utf-8");

export const assetHandlers = {
  "/assets/webauthn.js": script(webauthn as string),
  "/assets/passkeys.js": script(passkeys),
};
