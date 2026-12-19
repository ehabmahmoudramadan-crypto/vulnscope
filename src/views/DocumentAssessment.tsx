import type { ProgressEvent, ScanResult, Severity } from '../engine';
import LedgerRows from '../components/findings/LedgerRows';
import { CheckTable } from '../components/ui';
import { CoverageTable, LogPanel, TransportPanel } from '../components/panels';
import { targetPath } from './ConsoleAssessment';

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low'];

export default function DocumentAssessment({
  scan,
  log,
  running,
  error,
  onRun,
  onExport,
}: {
  scan: ScanResult | null;
  log: ProgressEvent[];
  running: boolean;
  error: string | null;
  onRun: () => void;
  onExport: () => void;
}) {
  if (!scan) {
    return (
      <div className="doc doc-blank">
        <div className="doc-cover">
          <span className="doc-brand">VULNSCOPE · WEB APPLICATION ASSESSMENT</span>
          <h1 className="doc-title">Assessment of the bundled demo target</h1>
          <p className="doc-lede">
            This document is generated from a run of the engine against the demo application that ships with this
            repository. Run the assessment and it fills in: summary, scope and method, every finding with its evidence
            and fix, and the raw response headers.
          </p>
          <button type="button" className="btn btn-primary" onClick={onRun} disabled={running}>
            {running ? 'Running…' : 'Run assessment'}
          </button>
        </div>
      </div>
    );
  }

  const finished = new Date(scan.finishedAt);
  const passed = scan.checks.filter((check) => check.status === 'pass').length;

  return (
    <div className="doc">
      <header className="doc-cover">
        <div className="doc-cover-top">
          <span className="doc-brand">VULNSCOPE · WEB APPLICATION ASSESSMENT</span>
          <span className="doc-date">{finished.toISOString().slice(0, 16).replace('T', ' ')} UTC</span>
        </div>
        <h1 className="doc-title">Assessment of the bundled demo target</h1>
        <p className="doc-lede">
          {scan.findings.length} findings across {scan.pages.length} pages, the worst scored {scan.score.max.toFixed(1)}{' '}
          on CVSS 3.1. Every finding below carries the evidence it was drawn from and the change that closes it.
        </p>
        <dl className="doc-meta">
          <div>
            <dt>Target</dt>
            <dd>{targetPath(scan)}</dd>
          </div>
          <div>
            <dt>Run</dt>
            <dd>{scan.id}</dd>
          </div>
          <div>
            <dt>Engine</dt>
            <dd>
              {scan.engine.version} · {scan.engine.rules} rules
            </dd>
          </div>
          <div>
            <dt>Duration</dt>
            <dd>{scan.durationMs} ms</dd>
          </div>
          <div>
            <dt>Mean score</dt>
            <dd>{scan.score.average.toFixed(1)}</dd>
          </div>
          <div>
            <dt>Checks</dt>
            <dd>{scan.checks.length}</dd>
          </div>
        </dl>
        <div className="doc-actions">
          <button type="button" className="btn btn-sm" onClick={onRun} disabled={running}>
            {running ? 'Running…' : 'Re-run'}
          </button>
          <button type="button" className="btn btn-sm btn-primary" onClick={onExport}>
            Download PDF
          </button>
        </div>
      </header>

      {error ? <p className="doc-error">The run stopped: {error}</p> : null}

      <section className="doc-sec">
        <h2>
          <span className="doc-n">01</span> Summary
        </h2>
        <div className="doc-band">
          {SEVERITIES.map((severity) => (
            <div className={`doc-band-cell sev-b-${severity}`} key={severity}>
              <span className="doc-band-n">{scan.score.bySeverity[severity]}</span>
              <span className="doc-band-k">{severity}</span>
            </div>
          ))}
        </div>
        <p>
          {scan.findings.length} findings across {scan.pages.length} pages. OWASP categories touched:{' '}
          {scan.score.owaspCovered.join(', ') || 'none'}. {passed} of {scan.checks.length} checks found nothing on this
          target.
        </p>
        <p className="doc-note">
          The mean is the arithmetic mean of every finding's base score. It sits next to the worst single score on
          purpose: an average alone hides the outlier, and a maximum alone hides the pile.
        </p>
      </section>

      <section className="doc-sec">
        <h2>
          <span className="doc-n">02</span> Scope and method
        </h2>
        <p>
          Covered: {scan.pages.map((page) => page.path).join(', ')}, plus {scan.scripts.length} script resources served
          from the same origin. Response headers came from the live response; page and script source was parsed in the
          browser. No request left the scope allowlist.
        </p>
        <p className="doc-note">
          The engine cannot be pointed at another host: the target path is fixed in the build and every request is
          checked against it before it is sent.
        </p>
      </section>

      <section className="doc-sec">
        <h2>
          <span className="doc-n">03</span> Findings
        </h2>
        <LedgerRows findings={scan.findings} />
      </section>

      <section className="doc-sec">
        <h2>
          <span className="doc-n">A</span> Coverage against the planted list
        </h2>
        <p className="doc-note">
          Every weakness in the demo target was written down in{' '}
          <span className="mono">src/data/demo-ground-truth.json</span> before the rules ran, so a finding outside that
          list is visible instead of buried in the count.
        </p>
        <CoverageTable scan={scan} />
      </section>

      <section className="doc-sec">
        <h2>
          <span className="doc-n">B</span> Every check
        </h2>
        <CheckTable checks={scan.checks} />
      </section>

      <section className="doc-sec">
        <h2>
          <span className="doc-n">C</span> Transport and run log
        </h2>
        <div className="panel-grid">
          <TransportPanel />
          <LogPanel log={log} running={running} />
        </div>
      </section>
    </div>
  );
}
