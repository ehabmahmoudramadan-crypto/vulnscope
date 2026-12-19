import type { ProgressEvent, ScanResult } from '../engine';
import Board from '../components/findings/Board';
import Disclosure from '../components/Disclosure';
import { CheckTable } from '../components/ui';
import { CoverageTable, GLYPH, LogPanel, ScopePanel, SEVERITY_ORDER, SEV_INK, TransportPanel } from '../components/panels';
import { targetPath } from './ConsoleAssessment';

export default function BoardAssessment({
  scan,
  log,
  running,
  error,
  onRun,
}: {
  scan: ScanResult | null;
  log: ProgressEvent[];
  running: boolean;
  error: string | null;
  onRun: () => void;
}) {
  if (!scan) {
    return (
      <div className="kpi-empty">
        <h1>No run yet</h1>
        <p>
          The board fills from one run of the engine against the bundled demo target: the exposure at the top, the
          categories underneath, then every finding grouped by severity.
        </p>
        <button type="button" className="btn btn-primary" onClick={onRun} disabled={running}>
          {running ? 'Running…' : 'Run assessment'}
        </button>
      </div>
    );
  }

  const worst = scan.findings[0];

  return (
    <>
      <section className="kpis">
        <div className="kpi">
          <span className="kpi-k">Findings</span>
          <span className="kpi-v">{scan.findings.length}</span>
          <span className="kpi-s">
            across {scan.pages.length} pages and {scan.scripts.length} scripts
          </span>
        </div>
        <div className="kpi">
          <span className="kpi-k">Highest CVSS</span>
          <span className="kpi-v" style={{ color: SEV_INK[worst.severity] }}>
            {scan.score.max.toFixed(1)}
          </span>
          <span className="kpi-s">{worst.title}</span>
        </div>
        <div className="kpi kpi-wide">
          <span className="kpi-k">Distribution</span>
          <div className="distro">
            {SEVERITY_ORDER.filter((severity) => scan.score.bySeverity[severity] > 0).map((severity) => (
              <span
                key={severity}
                className={`distro-seg sev-edge-${severity}`}
                style={{ flexGrow: scan.score.bySeverity[severity] }}
                title={`${scan.score.bySeverity[severity]} ${severity}`}
              />
            ))}
          </div>
          <ul className="legend">
            {SEVERITY_ORDER.map((severity) => (
              <li key={severity} style={{ color: SEV_INK[severity] }}>
                <span className="legend-glyph">{GLYPH[severity]}</span>
                <span className="legend-n">{scan.score.bySeverity[severity]}</span>
                <span className="legend-k">{severity}</span>
              </li>
            ))}
          </ul>
        </div>
        <div className="kpi kpi-meta">
          <span className="kpi-k">Target</span>
          <span className="kpi-mono">{targetPath(scan)}</span>
          <span className="kpi-k">Run</span>
          <span className="kpi-mono">
            {scan.id} · {scan.durationMs} ms
          </span>
          <button type="button" className="btn btn-sm" onClick={onRun} disabled={running}>
            {running ? 'Running…' : 'Re-run'}
          </button>
        </div>
      </section>

      {error ? (
        <div className="notice notice-error">
          <strong>The run stopped.</strong> {error}
        </div>
      ) : null}

      <div className="board-surface">
        <Board findings={scan.findings} />
      </div>

      <div className="discs">
        <Disclosure title="Coverage against the planted list" meta="written down before the rules ran">
          <CoverageTable scan={scan} />
        </Disclosure>
        <Disclosure
          title="Every check"
          meta={`${scan.checks.length} checks · ${scan.checks.filter((c) => c.status === 'pass').length} passed`}
        >
          <CheckTable checks={scan.checks} />
        </Disclosure>
        <Disclosure title="Scope, transport and run log" meta="allowlist · TLS handshake · request log">
          <div className="panel-grid">
            <ScopePanel scan={scan} />
            <TransportPanel />
            <LogPanel log={log} running={running} />
          </div>
        </Disclosure>
      </div>
    </>
  );
}
