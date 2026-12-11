import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const proxyTarget = process.env.VITE_API_PROXY_TARGET ?? "http://127.0.0.1:8080";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": proxyTarget,
      "/mcp": proxyTarget,
      "/v1": proxyTarget,
      "/.well-known": proxyTarget,
      "/oauth/authorize": proxyTarget,
      "/oauth/token": proxyTarget,
      "/auth": proxyTarget,
    },
  },
});
