import { defineConfig } from "vite";
import path from "path";

export default defineConfig({
  build: {
    outDir: path.resolve(__dirname, "../server/internal/web/dist"),
    emptyOutDir: true,
    sourcemap: false,
    target: "es2022",
    cssMinify: true,
  },
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:7420",
        changeOrigin: true,
        ws: true,
      },
    },
  },
});
