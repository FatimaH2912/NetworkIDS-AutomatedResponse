import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { fileURLToPath } from 'node:url';

// @shared points at ./shared so the browser demo mode runs the same business logic as the API.
export default defineConfig({
  plugins: [react()],
  resolve: { alias: { '@shared': fileURLToPath(new URL('./shared', import.meta.url)) } },
  // /api goes to the local backend, so the browser sees one origin (as on Vercel).
  server: { port: 5173, proxy: { '/api': { target: process.env.API_PROXY || 'http://localhost:4000', changeOrigin: false } } },
  build: { chunkSizeWarningLimit: 900 },
  // `npm test`: Vitest, in a simulated browser (jsdom). Tests live in tests/.
  test: { environment: 'jsdom', setupFiles: ['./tests/setup.js'], include: ['tests/**/*.test.{js,jsx}'] },
});
