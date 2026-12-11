import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const proxyTarget = process.env.VITE_API_PROXY_TARGET ?? "http://127.0.0.1:8080";

export default defineConfig({
  plugins: [react()],
  build: {
    rollupOptions: {
      output: {
        manualChunks: {
          "react-vendor": ["react", "react-dom", "react-router-dom"],
          "lucide-vendor": ["lucide-react"],
        },
      },
    },
  },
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
