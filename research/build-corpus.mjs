import { mkdir, writeFile, rm } from 'node:fs/promises';
import { samples } from './corpus.mjs';

const root = new URL('./corpus/', import.meta.url);
await rm(root, { recursive: true, force: true });
await mkdir(root, { recursive: true });

for (const sample of samples) {
  const extension = sample.kind === 'js' ? 'js' : 'html';
  await writeFile(new URL(`${sample.id}.${extension}`, root), sample.code + '\n', 'utf8');
}

console.log(`corpus: ${samples.length} samples written to research/corpus/ (${samples.filter((s) => s.planted.length).length} vulnerable, ${samples.filter((s) => !s.planted.length).length} clean)`);
