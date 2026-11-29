import { defineConfig } from "vite";
import solid from "vite-plugin-solid";

// The admin app is served from admin.<gw>/admin/ behind Cloudflare Access.
// It never shares an origin with consent or MCP traffic (C21).
export default defineConfig({
  base: "/admin/",
  plugins: [solid()],
  build: { target: "es2022", sourcemap: false },
});
