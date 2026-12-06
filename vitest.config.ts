import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      // An https issuer, so tests exercise the production rules.
      miniflare: { bindings: { YUGATE_ISSUER: "https://gate.test" } },
    }),
  ],
});
