import { scoreVector, severityOf } from '../.build/engine.mjs';

const cases = [
  ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8],
  ['CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1],
  ['CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N', 5.9],
  ['CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 7.8],
  ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', 0],
  ['CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H', 9.9],
  ['CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N', 1.6],
];

let failed = 0;
for (const [vector, expected] of cases) {
  const actual = scoreVector(vector);
  const ok = Math.abs(actual - expected) < 1e-9;
  if (!ok) failed += 1;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${vector} → ${actual} (expected ${expected}, ${severityOf(actual)})`);
}
if (failed > 0) {
  console.error(`${failed} of ${cases.length} CVSS vectors disagree with the specification`);
  process.exit(1);
}
console.log(`all ${cases.length} reference vectors match the CVSS 3.1 specification`);
