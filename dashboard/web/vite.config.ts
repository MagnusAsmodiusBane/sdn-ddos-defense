/// <reference types="vitest/config" />
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  // Relative asset paths, so the same build works where run_dashboard.py serves it (/) and on
  // GitHub Pages (/sdn-ddos-defense/).
  base: './',
  plugins: [react()],
  // npm run dev beside run_dashboard.py: the page reloads as you edit it and still gets live rows.
  server: { proxy: { '/api': 'http://127.0.0.1:8000' } },
  test: { include: ['src/**/*.test.ts'] },
})
