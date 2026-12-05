import js from "@eslint/js";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["node_modules/", ".wrangler/", ".scratch/"] },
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
    files: ["scripts/**/*.mjs", "test/**/*.mjs"],
    languageOptions: { globals: { process: "readonly", console: "readonly", URL: "readonly" } },
  },
);
