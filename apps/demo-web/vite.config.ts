import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    host: "127.0.0.1",
    proxy: {
      "/api/university": {
        target: "http://127.0.0.1:8101",
        changeOrigin: true,
        rewrite: (path) =>
          path.replace(/^\/api\/university/, ""),
      },

      "/api/employer": {
        target: "http://127.0.0.1:8102",
        changeOrigin: true,
        rewrite: (path) =>
          path.replace(/^\/api\/employer/, ""),
      },

      "/api/verifier": {
        target: "http://127.0.0.1:8200",
        changeOrigin: true,
        rewrite: (path) =>
          path.replace(/^\/api\/verifier/, ""),
      },
    },
  },
});