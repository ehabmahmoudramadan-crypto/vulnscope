import { writeFile } from 'node:fs/promises';
import { CONTENT_RULES } from '../.build/engine.mjs';
import { samples } from './corpus.mjs';

function analyse(sample) {
  const findings = [];
  for (const rule of CONTENT_RULES) {
    const hits = rule.run({
      pagePath: sample.id,
      headers: {},
      sources: [{ label: sample.id, text: sample.code, kind: sample.kind }],
      resourceStatus: {},
    });
    if (hits.length > 0) findings.push({ ruleId: rule.id, evidence: hits[0].evidence });
  }
  return findings;
}

// A deliberately naive detector, the kind of thing a grep-based script would do.
function baseline(sample) {
  const text = sample.code;
  return (
    /\.innerHTML\s*=/.test(text) ||
    /document\.write\s*\(/.test(text) ||
    /\beval\s*\(/.test(text) ||
    /http:\/\//.test(text)
  );
}

const perSample = [];
const perRule = new Map(CONTENT_RULES.map((rule) => [rule.id, { ruleId: rule.id, title: rule.title, planted: 0, detected: 0, missed: 0, falsePositives: 0 }]));
let tp = 0, fp = 0, fn = 0, tn = 0;
let baseTp = 0, baseFp = 0, baseFn = 0, baseTn = 0;
const falsePositiveList = [];
const missList = [];

for (const sample of samples) {
  const findings = analyse(sample);
  const detectedIds = findings.map((f) => f.ruleId);
  const planted = new Set(sample.planted);

  for (const id of planted) {
    const stats = perRule.get(id);
    if (!stats) continue;
    stats.planted += 1;
    if (detectedIds.includes(id)) stats.detected += 1;
    else { stats.missed += 1; missList.push({ sample: sample.id, ruleId: id, note: sample.note }); }
  }
  for (const finding of findings) {
    if (planted.has(finding.ruleId)) continue;
    perRule.get(finding.ruleId).falsePositives += 1;
    falsePositiveList.push({ sample: sample.id, ruleId: finding.ruleId, evidence: finding.evidence, note: sample.note });
  }

  const engineSaysVulnerable = findings.length > 0;
  const actuallyVulnerable = planted.size > 0;
  if (engineSaysVulnerable && actuallyVulnerable) tp += 1;
  else if (engineSaysVulnerable && !actuallyVulnerable) fp += 1;
  else if (!engineSaysVulnerable && actuallyVulnerable) fn += 1;
  else tn += 1;

  const baseSaysVulnerable = baseline(sample);
  if (baseSaysVulnerable && actuallyVulnerable) baseTp += 1;
  else if (baseSaysVulnerable && !actuallyVulnerable) baseFp += 1;
  else if (!baseSaysVulnerable && actuallyVulnerable) baseFn += 1;
  else baseTn += 1;

  perSample.push({
    id: sample.id,
    kind: sample.kind,
    planted: sample.planted,
    detected: detectedIds,
    note: sample.note,
    verdict: engineSaysVulnerable === actuallyVulnerable ? 'agree' : engineSaysVulnerable ? 'false positive' : 'miss',
  });
}

const ratio = (n, d) => (d === 0 ? null : Math.round((n / d) * 1000) / 1000);
const metrics = (a, b, c, d) => ({
  truePositives: a,
  falsePositives: b,
  falseNegatives: c,
  trueNegatives: d,
  precision: ratio(a, a + b),
  recall: ratio(a, a + c),
  f1:
    a + b === 0 || a + c === 0
      ? null
      : Math.round(((2 * a) / (2 * a + b + c)) * 1000) / 1000,
  accuracy: ratio(a + d, a + b + c + d),
});

const ruleRows = [...perRule.values()].filter((row) => row.planted > 0 || row.falsePositives > 0);

const results = {
  generated: new Date().toISOString(),
  engine: { rules: CONTENT_RULES.length, scope: 'content rules only; header rules are presence checks with no false-positive surface' },
  corpus: {
    samples: samples.length,
    vulnerable: samples.filter((s) => s.planted.length > 0).length,
    clean: samples.filter((s) => s.planted.length === 0).length,
    plantedIssues: samples.reduce((acc, s) => acc + s.planted.length, 0),
    authoredBy: 'the same author as the rules (optimistic case)',
  },
  sampleLevel: metrics(tp, fp, fn, tn),
  baseline: metrics(baseTp, baseFp, baseFn, baseTn),
  perRule: ruleRows,
  falsePositives: falsePositiveList,
  misses: missList,
  perSample,
};

await writeFile(new URL('./results.json', import.meta.url), JSON.stringify(results, null, 2) + '\n', 'utf8');
await writeFile(new URL('../src/data/research.json', import.meta.url), JSON.stringify(results, null, 2) + '\n', 'utf8');

console.log(`samples: ${results.corpus.samples} (${results.corpus.vulnerable} vulnerable / ${results.corpus.clean} clean, ${results.corpus.plantedIssues} planted issues)`);
console.log(`engine   precision ${results.sampleLevel.precision}  recall ${results.sampleLevel.recall}  f1 ${results.sampleLevel.f1}  (tp ${tp} fp ${fp} fn ${fn} tn ${tn})`);
console.log(`baseline precision ${results.baseline.precision}  recall ${results.baseline.recall}  f1 ${results.baseline.f1}  (tp ${baseTp} fp ${baseFp} fn ${baseFn} tn ${baseTn})`);
for (const row of ruleRows) {
  console.log(`  ${row.ruleId.padEnd(11)} planted ${String(row.planted).padStart(2)}  detected ${String(row.detected).padStart(2)}  missed ${String(row.missed).padStart(2)}  fp ${row.falsePositives}`);
}
if (falsePositiveList.length) console.log('false positives:', JSON.stringify(falsePositiveList, null, 2));
if (missList.length) console.log('misses:', JSON.stringify(missList, null, 2));
