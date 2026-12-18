import { build } from 'esbuild';
import { mkdir } from 'node:fs/promises';

await mkdir('.build', { recursive: true });
await build({
  entryPoints: ['src/engine/node-entry.ts'],
  bundle: true,
  format: 'esm',
  platform: 'neutral',
  target: 'es2020',
  outfile: '.build/engine.mjs',
  logLevel: 'error',
});
console.log('engine bundle → .build/engine.mjs');
