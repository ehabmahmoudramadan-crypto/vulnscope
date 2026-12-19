import { useState } from 'react';
import type { ProgressEvent, ScanResult } from '../engine';
import { ALL_RULES } from '../engine';
import Disclosure from '../components/Disclosure';
import PageHead from '../components/PageHead';
import FindingsList from '../components/findings/FindingsList';
import Inspector from '../components/findings/Inspector';
import { CheckTable } from '../components/ui';
import {
  CoverageTable,
  LogPanel,
  RunFacts,
  ScopePanel,
  SeverityLegend,
  TransportPanel,
} from '../components/panels';

export function targetPath(scan: ScanResult | null) {
  return scan ? scan.target.replace(/^https?:\/\/[^/]+/, '') : '/demo/**';
}

function Skeleton() {
  return (
    <ol className="flist skeleton" aria-hidden="true">
      {Array.from({ length: 9 }, (_, index) => (
        <li key={index} className="skeleton-row">
          <span className="skeleton-score" />
          <span className="skeleton-lines">
            <span className="skeleton-line" style={{ width: `${72 - index * 3}%` }} />
            <span className="skeleton-line skeleton-line-sm" style={{ width: `${40 + (index % 3) * 8}%` }} />
          </span>
        </li>
      ))}
    </ol>
  );
}

export default function ConsoleAssessment({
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
  const [picked, setPicked] = useState<string | null>(null);
  const findings = scan?.findings ?? [];
  const first = findings[0];
  const fallbackKey = first ? `${first.ruleId}-0` : null;
  const selected = picked ?? fallbackKey;
  const selectedIndex = Math.max(
    0,
    findings.findIndex((finding, index) => `${finding.ruleId}-${index}` === selected),
  );
  const selectedFinding = findings[selectedIndex] ?? first;
  const step = (delta: number) => {
    const next = findings[selectedIndex + delta];
    if (next) setPicked(`${next.ruleId}-${selectedIndex + delta}`);
  };

  const sub = scan
    ? `${findings.length} findings across ${scan.pages.length} pages. The worst is ${findings[0].title.toLowerCase()}, at ${scan.score.max.toFixed(1)}.`
    : 'The demo application bundled with this workbench, with its weaknesses left in on purpose.';

  return (
    <>
      <PageHead
        eyebrow="Assessment"
        title={<span className="page-target">{targetPath(scan)}</span>}
        sub={sub}
        actions={
          <button type="button" className="btn btn-primary" onClick={onRun} disabled={running}>
            {running ? 'Running…' : scan ? 'Re-run' : 'Run assessment'}
          </button>
        }
      >
        {scan ? (
          <div className="head-meta">
            <RunFacts scan={scan} />
            <SeverityLegend scan={scan} />
          </div>
        ) : null}
      </PageHead>

      {error ? (
        <div className="notice notice-error">
          <strong>The assessment stopped.</strong> {error}
          <span className="notice-note">
            The demo target is served from the same path as this page. If the path is wrong every request 404s and there
            is nothing to assess. Check the network panel for the failing request before changing a rule.
          </span>
          <button type="button" className="btn btn-sm" onClick={onRun}>
            Try again
          </button>
        </div>
      ) : null}

      <div className={`workspace${picked ? ' is-detail' : ''}`}>
        <section className="pane">
          <header className="pane-head">
            <h2>Findings</h2>
            <span className="pane-meta">{scan ? `${findings.length} · CVSS order` : `${ALL_RULES.length} rules ready`}</span>
          </header>
          {running && !scan ? <Skeleton /> : null}
          {scan ? (
            <FindingsList
              findings={findings}
              selected={selected}
              onSelect={(key) => {
                setPicked(key);
                if (window.matchMedia('(max-width: 760px)').matches) {
                  document.querySelector('.workspace')?.scrollIntoView({ block: 'start', behavior: 'smooth' });
                }
              }}
            />
          ) : null}
          {!scan && !running ? (
            <div className="pane-empty">
              <p>No run yet. The engine fetches the three demo pages, reads the headers, parses the scripts it ships and runs every rule against what came back.</p>
              <button type="button" className="btn btn-primary" onClick={onRun}>
                Run assessment
              </button>
            </div>
          ) : null}
        </section>

        <section className="pane pane-detail">
          <header className="pane-head">
            <button type="button" className="pane-back" onClick={() => setPicked(null)}>
              ← Findings
            </button>
            <h2>{selectedFinding ? `Finding ${selectedIndex + 1} of ${findings.length}` : 'Finding'}</h2>
            <div className="pane-nav">
              <button
                type="button"
                className="pane-nav-btn"
                onClick={() => step(-1)}
                disabled={selectedIndex <= 0}
                aria-label="Previous finding"
              >
                ↑
              </button>
              <button
                type="button"
                className="pane-nav-btn"
                onClick={() => step(1)}
                disabled={selectedIndex >= findings.length - 1}
                aria-label="Next finding"
              >
                ↓
              </button>
            </div>
          </header>
          {selectedFinding ? (
            <Inspector finding={selectedFinding} index={selectedIndex} />
          ) : (
            <div className="pane-empty">
              <p>Select a finding to read its evidence here.</p>
            </div>
          )}
        </section>
      </div>

      {scan ? (
        <div className="discs">
          <Disclosure
            title="Coverage against the planted list"
            meta="written down before the rules ran"
          >
            <CoverageTable scan={scan} />
          </Disclosure>
          <Disclosure
            title="Every check"
            meta={`${scan.checks.length} checks · ${scan.checks.filter((c) => c.status === 'pass').length} passed · ${
              scan.checks.filter((c) => c.status === 'error').length
            } errored`}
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
      ) : null}
    </>
  );
}
