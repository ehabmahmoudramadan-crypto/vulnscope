import { useCallback, useEffect, useRef, useState } from 'react';
import type { ProgressEvent, ScanResult, Severity } from './engine';
import { ALL_RULES, ENGINE_VERSION, runScan } from './engine';
import AssessmentView from './components/AssessmentView';
import ReportView from './components/ReportView';
import ResearchView from './components/ResearchView';
import { DIRECTIONS, readDirection } from './directions';
import type { Dir } from './directions';

type Tab = 'assessment' | 'report' | 'research';

const TABS: Array<{ id: Tab; label: string }> = [
  { id: 'assessment', label: 'Assessment' },
  { id: 'report', label: 'Report' },
  { id: 'research', label: 'Research' },
];

const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low'];
const GLYPH: Record<Severity, string> = { critical: '◆', high: '▲', medium: '●', low: '▪' };
const SEV_INK: Record<Severity, string> = {
  critical: 'var(--crit)',
  high: 'var(--high)',
  medium: 'var(--med)',
  low: 'var(--low)',
};

function Mark() {
  return (
    <svg className="mark" viewBox="0 0 20 20" width="16" height="16" aria-hidden="true">
      <circle cx="10" cy="10" r="6.2" fill="none" stroke="currentColor" strokeWidth="1.1" />
      <path d="M10 0.8v4.2M10 15v4.2M0.8 10h4.2M15 10h4.2" stroke="currentColor" strokeWidth="1.1" />
      <circle cx="10" cy="10" r="1.4" fill="#ff4d5e" />
    </svg>
  );
}

function DirectionBar({ dir, onPick }: { dir: Dir; onPick: (next: Dir) => void }) {
  const current = DIRECTIONS.find((item) => item.id === dir) ?? DIRECTIONS[0];
  return (
    <div className="dirbar">
      <span className="dirbar-k">Design direction</span>
      <div className="dirbar-opts" role="group" aria-label="Design direction">
        {DIRECTIONS.map((item) => (
          <button
            key={item.id}
            type="button"
            className={`diropt${dir === item.id ? ' is-on' : ''}`}
            aria-pressed={dir === item.id}
            onClick={() => onPick(item.id)}
          >
            <span className="diropt-code">{item.code}</span>
            <span className="diropt-name">{item.name}</span>
          </button>
        ))}
      </div>
      <span className="dirbar-aud">{current.audience}</span>
    </div>
  );
}

function RunStrip({ scan, running }: { scan: ScanResult | null; running: boolean }) {
  const cells: Array<{ k: string; v: string; title?: string; cls?: string }> = [
    {
      k: 'target',
      v: scan ? scan.target.replace(/^https?:\/\/[^/]+/, '') : '/demo/**',
      cls: 'is-target',
      title: scan?.target,
    },
    { k: 'run', v: scan?.id ?? '—' },
    { k: 'findings', v: scan ? String(scan.findings.length) : '—' },
    { k: 'highest', v: scan ? scan.score.max.toFixed(1) : '—' },
    { k: 'mean', v: scan ? scan.score.average.toFixed(1) : '—' },
    {
      k: 'checks',
      v: scan ? String(scan.checks.length) : '—',
      title: scan
        ? `${scan.checks.filter((c) => c.status === 'pass').length} passed · ${scan.checks.filter((c) => c.status === 'error').length} errored`
        : undefined,
    },
    { k: 'duration', v: scan ? `${scan.durationMs} ms` : '—' },
    { k: 'engine', v: `${ENGINE_VERSION} · ${ALL_RULES.length} rules` },
  ];

  return (
    <div className="strip" role="status" aria-label="Last run">
      {cells.map((cell) => (
        <div className="strip-cell" key={cell.k} title={cell.title}>
          <span className="strip-k">{cell.k}</span>
          <span className={`strip-v${cell.cls ? ` ${cell.cls}` : ''}`}>{cell.v}</span>
        </div>
      ))}
      <div className="strip-sev">
        {scan ? (
          SEVERITY_ORDER.map((severity) => (
            <div className="strip-sev-cell" key={severity} title={`${severity} findings`}>
              <span className="glyph" style={{ color: SEV_INK[severity] }}>
                {GLYPH[severity]}
              </span>
              <span style={{ color: SEV_INK[severity] }}>{scan.score.bySeverity[severity]}</span>
            </div>
          ))
        ) : (
          <div className="strip-sev-cell" style={{ color: 'var(--fg3)' }}>
            {running ? 'scanning' : 'no run yet'}
          </div>
        )}
      </div>
    </div>
  );
}

export default function App() {
  const [tab, setTab] = useState<Tab>('assessment');
  const [dir, setDir] = useState<Dir>(readDirection);
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [log, setLog] = useState<ProgressEvent[]>([]);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const started = useRef(false);

  const start = useCallback(async () => {
    setRunning(true);
    setError(null);
    setLog([]);
    try {
      const result = await runScan((event) => setLog((previous) => [...previous, event]));
      setScan(result);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'The assessment could not run.');
    } finally {
      setRunning(false);
    }
  }, []);

  useEffect(() => {
    const onHash = () => setDir(readDirection());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const pick = (next: Dir) => {
    setDir(next);
    window.history.replaceState(null, '', `#${next}`);
  };

  useEffect(() => {
    if (started.current) return;
    started.current = true;
    void start();
  }, [start]);

  const state = error ? 'stopped' : running ? 'running' : scan ? 'complete' : 'idle';

  return (
    <div className="app" data-dir={dir}>
      <div className="topstack">
        <header className="bar">
          <div className="bar-left">
            <button type="button" className="brand" onClick={() => setTab('assessment')}>
              <Mark />
              <span className="brand-name">VulnScope</span>
            </button>
            <span className="chip chip-dim">v{ENGINE_VERSION}</span>
            <span className="chip chip-dim">{ALL_RULES.length} rules</span>
          </div>

          <nav className="tabs" role="tablist" aria-label="Views">
            {TABS.map((item) => (
              <button
                key={item.id}
                type="button"
                role="tab"
                aria-selected={tab === item.id}
                className="tab"
                onClick={() => setTab(item.id)}
              >
                {item.label}
              </button>
            ))}
          </nav>

          <div className="bar-right">
            <span className={`led${running ? ' is-live' : error ? ' is-err' : scan ? ' is-done' : ''}`} />
            <span className="bar-state">{state}</span>
            <button type="button" className="btn btn-primary" onClick={start} disabled={running}>
              {running ? 'Running…' : scan ? 'Re-run' : 'Run assessment'}
            </button>
          </div>
        </header>
        <DirectionBar dir={dir} onPick={pick} />
        <RunStrip scan={scan} running={running} />
      </div>

      <main className="main">
        {tab === 'assessment' ? (
          <AssessmentView scan={scan} log={log} running={running} error={error} onRun={start} dir={dir} />
        ) : null}
        {tab === 'report' ? <ReportView scan={scan} onRun={start} /> : null}
        {tab === 'research' ? <ResearchView scan={scan} /> : null}
      </main>

      <footer className="foot">
        <div>
          <span className="foot-label">Target</span>
          <span className="mono">/demo/** — the demo application bundled with this workbench</span>
        </div>
        <div>
          <span className="foot-label">Source</span>
          <a href="https://github.com/ehabmahmoudramadan-crypto/vulnscope" rel="noopener">
            github.com/ehabmahmoudramadan-crypto/vulnscope
          </a>
        </div>
        <div>
          <span className="foot-label">Note</span>
          <span>Every request is made from your browser to this site. Nothing is sent anywhere else.</span>
        </div>
      </footer>
    </div>
  );
}
