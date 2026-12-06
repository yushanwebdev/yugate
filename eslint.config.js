import js from "@eslint/js";
import tseslint from "typescript-eslint";

export default tseslint.config(
  // The last one is vendored and never edited (ADR-0008).
  { ignores: ["node_modules/", ".wrangler/", "**/.wrangler/", ".scratch/", "test/fixtures/conformance-ref/"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ["src/**/*.ts"],
    ignores: ["src/log/**"],
    // Only the allowlisted logger writes logs (ADR-0013).
    rules: { "no-console": "error" },
  },
  {
    // Raw sockets would bypass the egress guard (ADR-0005).
    rules: {
      "no-restricted-imports": ["error", { paths: [{ name: "cloudflare:sockets", message: "Forbidden by ADR-0005." }] }],
      "no-restricted-syntax": [
        "error",
        { selector: "ImportExpression[source.value='cloudflare:sockets']", message: "Forbidden by ADR-0005." },
      ],
    },
  },
  {
    // The throwaway probe Worker runs on workerd, not Node.
    files: ["scripts/egress-probe/worker.mjs"],
    languageOptions: { globals: { performance: "readonly" } },
  },
  {
    files: ["scripts/**/*.mjs", "test/**/*.mjs"],
    languageOptions: { globals: { process: "readonly", console: "readonly", URL: "readonly" } },
  },
);
