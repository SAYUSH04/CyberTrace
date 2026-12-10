import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// The dashboard calls /api/...; in development Vite forwards those calls to the
// FastAPI backend, so both run side by side without CORS problems.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://127.0.0.1:8000',
    },
  },
})
