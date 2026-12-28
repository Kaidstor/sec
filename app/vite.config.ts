import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { stableDist } from "./scripts/stable-dist.mjs";

export default defineConfig(async () => ({
  plugins: [react(), tailwindcss(), stableDist()],
  server: { port: 1430, strictPort: true, watch: { ignored: ["**/src-tauri/**"] } },
}));
