import { readFileSync } from 'node:fs'
import { defineConfig } from 'vitest/config'
import react from '@vitejs/plugin-react'

const api = process.env.DRIFT_API ?? 'http://localhost:8000'

// The browser tests run on `vite preview`, so give it the headers that nginx adds
const nginx = readFileSync(new URL('nginx.conf', import.meta.url), 'utf8')
const headers = Object.fromEntries([...nginx.matchAll(/add_header (\S+) "([^"]*)"/g)].map(([, name, value]) => [name, value]))

export default defineConfig({
  plugins: [react()],
  server: {
    port: 3000,
    proxy: {
      '/api': api,
      '/ws': { target: api.replace(/^http/, 'ws'), ws: true },
    },
  },
  preview: { headers },
  build: {
    outDir: 'dist',
    sourcemap: true,
  },
  test: {
    environment: 'jsdom',
    include: ['src/**/*.test.{ts,tsx}'],
    setupFiles: ['src/test/setup.ts'],
    env: { TZ: 'America/Los_Angeles' },
  },
})
