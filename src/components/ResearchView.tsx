import type { ScanResult } from '../engine';
import { HEADER_RULES } from '../engine';
import researchRaw from '../data/research.json';
import groundTruth from '../data/demo-ground-truth.json';
import PageHead from './PageHead';
import { Section } from './ui';

interface RuleRow {
  ruleId: string;
  title: string;
  planted: number;
  detected: number;
  missed: number;
  falsePositives: number;
}

interface Metrics {
  truePositives: number;
  falsePositives: number;
  falseNegatives: number;
  trueNegatives: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  accuracy: number | null;
}

interface ResearchData {
  generated: string;
  corpus: { samples: number; vulnerable: number; clean: number; plantedIssues: number; authoredBy: string };
  sampleLevel: Metrics;
  baseline: Metrics;
  perRule: RuleRow[];
  falsePositives: Array<{ sample: string; ruleId: string; evidence: string; note: string }>;
  misses: Array<{ sample: string; ruleId: string; note: string }>;
}

const research = researchRaw as unknown as ResearchData;
const hasData = Boolean(research && research.sampleLevel);

function pct(value: number | null) {
  return value === null ? '—' : `${(value * 100).toFixed(1)}%`;
}

function Bar({ value }: { value: number | null }) {
  const width = value === null ? 0 : Math.max(2, Math.round(value * 100));
  return (
    <span className="meter" aria-hidden="true">
      <span className="meter-fill" style={{ width: `${width}%` }} />
    </span>
  );
}

function DemoCheck({ scan }: { scan: ScanResult | null }) {
  if (!scan) {
    return (
      <Section title="On the demo target" note="Run an assessment to compare the engine against the planted list in the demo app.">
        <p className="muted">No run in this session yet.</p>
      </Section>
    );
  }
  const planted = groundTruth.planted.map((item) => item.ruleId);
  const found = new Set(scan.findings.map((finding) => finding.ruleId));
  const covered = planted.filter((ruleId) => found.has(ruleId));
  const headerIds = new Set(HEADER_RULES.map((rule) => rule.id));
  const unexpected = [...found].filter((ruleId) => !planted.includes(ruleId) && !headerIds.has(ruleId));

  return (
    <Section
      title="On the demo target"
      meta="a second measurement, separate from the corpus"
      note={`The corpus was written by the same hand as the rules, which flatters both. The demo target is the other way round: its weaknesses were fixed in the source first, and the run has to find them without being told where to look. ${groundTruth.planted.length} rule-level weaknesses are planted across four files.`}
    >
      <div className="stat-row">
        <div className="stat">
          <span className="stat-n">
            {covered.length}
            <span>/{planted.length}</span>
          </span>
          <span className="stat-k">planted weaknesses found in the live run</span>
        </div>
        <div className="stat">
          <span className="stat-n">{unexpected.length}</span>
          <span className="stat-k">findings outside the planted list</span>
        </div>
        <div className="stat">
          <span className="stat-n">{scan.findings.length - unexpected.length - headerIds.size}</span>
          <span className="stat-k">app findings accounted for by the ground truth</span>
        </div>
      </div>
      {unexpected.length > 0 ? (
        <p className="stat-warn">
          Outside the list: {unexpected.join(', ')}. Either the demo changed after the ground truth was written, or the
          rule is over-eager. Both are worth knowing.
        </p>
      ) : null}
    </Section>
  );
}

export default function ResearchView({ scan }: { scan: ScanResult | null }) {
  if (!hasData) {
    return (
      <Section title="No evaluation generated" note="The numbers on this page come from a real run of the engine, not a constant in the source.">
        <p>
          Run <span className="mono">npm run research</span> to build the corpus and measure the engine.
        </p>
      </Section>
    );
  }

  return (
    <>
      <PageHead
        eyebrow="Research"
        title="Does it actually detect anything?"
        sub="A rule set is a set of guesses about what dangerous code looks like. These numbers measure how often the guesses are right, on a corpus published in the repository so they can be checked or contradicted."
      />
      <Section
        title="Results"
        meta={`n = ${research.corpus.samples} files · generated ${research.generated.slice(0, 10)}`}
      >
        <div className="stat-row">
          <div className="stat">
            <span className="stat-n">{pct(research.sampleLevel.precision)}</span>
            <span className="stat-k">precision</span>
            <Bar value={research.sampleLevel.precision} />
          </div>
          <div className="stat">
            <span className="stat-n">{pct(research.sampleLevel.recall)}</span>
            <span className="stat-k">recall</span>
            <Bar value={research.sampleLevel.recall} />
          </div>
          <div className="stat">
            <span className="stat-n">{pct(research.sampleLevel.f1)}</span>
            <span className="stat-k">F1</span>
            <Bar value={research.sampleLevel.f1} />
          </div>
          <div className="stat">
            <span className="stat-n">{research.corpus.samples}</span>
            <span className="stat-k">
              files scored · {research.corpus.vulnerable} vulnerable, {research.corpus.clean} clean
            </span>
          </div>
        </div>

        <table className="checks">
          <thead>
            <tr>
              <th>Detector</th>
              <th className="num">TP</th>
              <th className="num">FP</th>
              <th className="num">FN</th>
              <th className="num">TN</th>
              <th className="num">Precision</th>
              <th className="num">Recall</th>
              <th className="num">F1</th>
            </tr>
          </thead>
          <tbody>
            <tr className="is-ours">
              <td>VulnScope rule engine</td>
              <td className="num">{research.sampleLevel.truePositives}</td>
              <td className="num">{research.sampleLevel.falsePositives}</td>
              <td className="num">{research.sampleLevel.falseNegatives}</td>
              <td className="num">{research.sampleLevel.trueNegatives}</td>
              <td className="num">{pct(research.sampleLevel.precision)}</td>
              <td className="num">{pct(research.sampleLevel.recall)}</td>
              <td className="num">{pct(research.sampleLevel.f1)}</td>
            </tr>
            <tr>
              <td>Naive pattern baseline</td>
              <td className="num">{research.baseline.truePositives}</td>
              <td className="num">{research.baseline.falsePositives}</td>
              <td className="num">{research.baseline.falseNegatives}</td>
              <td className="num">{research.baseline.trueNegatives}</td>
              <td className="num">{pct(research.baseline.precision)}</td>
              <td className="num">{pct(research.baseline.recall)}</td>
              <td className="num">{pct(research.baseline.f1)}</td>
            </tr>
          </tbody>
        </table>
      </Section>

      <Section title="Method" meta="how the numbers are produced">
        <div className="method-grid">
          <div>
            <span className="block-k">Sample</span>
            <p>
              {research.corpus.samples} files: {research.corpus.vulnerable} with a weakness planted,{' '}
              {research.corpus.clean} that look similar but are safe. {research.corpus.plantedIssues} weaknesses are
              planted in total. Every file is 3 to 5 lines, which is small on purpose: it isolates one decision per
              sample instead of drowning it in a whole application.
            </p>
          </div>
          <div>
            <span className="block-k">Scoring</span>
            <p>
              A sample counts as detected when the engine reports at least one finding for it. A finding on a clean
              sample is a false positive; a planted weakness with no matching finding is a miss. Precision is true
              positives over true plus false positives, recall is true positives over true positives plus misses.
            </p>
          </div>
          <div>
            <span className="block-k">Comparison</span>
            <p>
              The same corpus is scored by a naive detector: any hit on <span className="mono">innerHTML =</span>,{' '}
              <span className="mono">document.write(</span>, <span className="mono">eval(</span> or{' '}
              <span className="mono">http://</span>. That is the shape of a grep-based scan, and it is the baseline this
              engine has to beat to be worth running.
            </p>
          </div>
          <div>
            <span className="block-k">Excluded</span>
            <p>
              The {HEADER_RULES.length} header rules are left out: they test for the presence of a response header, so
              they cannot produce a false positive on a file and would only inflate the score.
            </p>
          </div>
        </div>
      </Section>

      <Section title="Per rule" meta="where the misses and the noise would show up" flush>
        <table className="checks">
          <thead>
            <tr>
              <th>Rule</th>
              <th>Checks</th>
              <th className="num">Planted</th>
              <th className="num">Found</th>
              <th className="num">Missed</th>
              <th className="num">False pos.</th>
            </tr>
          </thead>
          <tbody>
            {research.perRule.map((row) => (
              <tr key={row.ruleId} className={row.missed > 0 || row.falsePositives > 0 ? 'check-error' : ''}>
                <td className="mono">{row.ruleId}</td>
                <td>{row.title}</td>
                <td className="num">{row.planted}</td>
                <td className="num">{row.detected}</td>
                <td className="num">{row.missed}</td>
                <td className="num">{row.falsePositives}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Section>

      <Section title="What it got wrong" meta="published rather than hidden">
        {research.misses.length === 0 && research.falsePositives.length === 0 ? (
          <p className="muted">
            No misses and no false positives in this corpus. That is a statement about the corpus too.
          </p>
        ) : null}
        {research.misses.length > 0 ? (
          <div className="wrong">
            <span className="block-k">Misses</span>
            <ul>
              {research.misses.map((miss) => (
                <li key={`${miss.sample}-${miss.ruleId}`}>
                  <span className="mono">{miss.sample}</span> <span className="mono muted">{miss.ruleId}</span> —{' '}
                  {miss.note}
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        {research.falsePositives.length > 0 ? (
          <div className="wrong">
            <span className="block-k">False positives</span>
            <ul>
              {research.falsePositives.map((fp) => (
                <li key={`${fp.sample}-${fp.ruleId}`}>
                  <span className="mono">{fp.sample}</span> <span className="mono muted">{fp.ruleId}</span> — {fp.note}
                  <pre>{fp.evidence}</pre>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </Section>

      <DemoCheck scan={scan} />

      <Section title="Limits of this measurement" meta="five reasons to distrust the numbers above">
        <ol className="limits">
          <li>
            The corpus was written by the same person who wrote the rules ({research.corpus.authoredBy}). It tests the
            cases the author thought of, which is the optimistic case, not the realistic one.
          </li>
          <li>
            Files are 3 to 5 lines. Real pages are thousands, and long files give a taint analysis more chances to lose
            track of a value, not fewer.
          </li>
          <li>
            Single annotator, no second opinion on the labels. A disputed label would move the numbers and there is
            nobody to arbitrate it.
          </li>
          <li>
            Detection is static. Nothing here measures whether a browser would actually execute an injected payload;
            that is what the replay in the assessment view is for, and it only covers one finding.
          </li>
          <li>
            One known structural blind spot is visible in the misses list: taint that crosses a function boundary is not
            followed, so a value passed into a renderer is treated as clean.
          </li>
        </ol>
      </Section>
    </>
  );
}
