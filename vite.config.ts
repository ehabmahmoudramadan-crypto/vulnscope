import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Served from GitHub Pages at /vulnscope/, so every asset URL is rooted there.
export default defineConfig({
  base: '/vulnscope/',
  plugins: [react()],
  build: {
    target: 'es2020',
    // One file out: the published page is inlined into index.html by
    // scripts/inline-build.mjs, so a lazily split chunk would 404.
    rollupOptions: { output: { inlineDynamicImports: true } },
    assetsInlineLimit: 0,
    cssCodeSplit: false,
    reportCompressedSize: false,
  },
});
