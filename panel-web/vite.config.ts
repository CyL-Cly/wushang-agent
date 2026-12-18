import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// Assets are referenced relatively so the whole application also works when it
// is served under a random security entry prefix (https://host:port/<entry>/).
export default defineConfig({
  base: './',
  plugins: [vue()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    assetsInlineLimit: 0,
    cssCodeSplit: true,
    sourcemap: false,
    chunkSizeWarningLimit: 4096,
  },
  server: {
    port: 5173,
    proxy: {},
  },
})