import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

export default defineConfig({
  plugins: [vue()],
  envPrefix: 'VITE_ADMIN_',
  server: {
    port: 5174,
    strictPort: false,
    proxy: {
      '/bff/admin/': 'http://127.0.0.1:8080',
    },
  },
  preview: { port: 4174, strictPort: false },
  build: { outDir: 'dist' },
})
