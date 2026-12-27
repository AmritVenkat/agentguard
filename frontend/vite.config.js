import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    // AG_API lets the UI talk to a backend on another port (e.g. when 8000 is taken).
    proxy: { '/api': { target: process.env.AG_API || 'http://127.0.0.1:8000', changeOrigin: true } },
  },
})
