import { createReadStream, existsSync } from 'node:fs';
import { basename, join } from 'node:path';
import { defineConfig, type Plugin } from 'vitest/config';
import react from '@vitejs/plugin-react';

/** Added at build time only, because the dev server needs inline scripts. */
const csp: Plugin = {
  name: 'vantage-csp',
  apply: 'build',
  transformIndexHtml: () => [{
    tag: 'meta', injectTo: 'head-prepend',
    attrs: {
      'http-equiv': 'Content-Security-Policy',
      content: "default-src 'self'; connect-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'",
    },
  }],
};

/** The pictures exist once, next to the built page. The dev server reads them from there. */
const screenshots: Plugin = {
  name: 'vantage-screenshots',
  configureServer: (server) => {
    server.middlewares.use('/screenshots', (req, res, next) => {
      const file = join(import.meta.dirname, '../screenshots', basename(req.url ?? ''));
      if (!file.endsWith('.png') || !existsSync(file)) return next();
      res.setHeader('Content-Type', 'image/png');
      createReadStream(file).pipe(res);
    });
  },
};

// Relative base and one classic script, so the built page works from any static host, any sub-path and directly from disk.
export default defineConfig(({ command, isPreview }) => ({
  base: './',
  plugins: [react(), csp, screenshots],
  server: { host: '127.0.0.1', port: 5180, strictPort: true },
  preview: { host: '127.0.0.1', port: 5180, strictPort: true },
  build: {
    outDir: command === 'serve' && isPreview ? '..' : 'dist', sourcemap: false, modulePreload: false, cssCodeSplit: false, chunkSizeWarningLimit: 1500,
    rollupOptions: { output: { format: 'iife' } },
  },
  test: { include: ['tests/**/*.test.{ts,tsx}'] },
}));
