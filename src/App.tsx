import { useCallback, useEffect, useRef, useState } from 'react';
import type { ProgressEvent, ScanResult } from './engine';
import { ALL_RULES, ENGINE_VERSION, runScan } from './engine';
import AssessmentView from './components/AssessmentView';
import ReportView from './components/ReportView';
import ResearchView from './components/ResearchView';

type Tab = 'assessment' | 'report' | 'research';

const TABS: Array<{ id: Tab; label: string }> = [
  { id: 'assessment', label: 'Assessment' },
  { id: 'report', label: 'Report' },
  { id: 'research', label: 'Research' },
];

function Mark() {
  return (
    <svg className="mark" viewBox="0 0 20 20" width="16" height="16" aria-hidden="true">
      <circle cx="10" cy="10" r="6.2" fill="none" stroke="currentColor" strokeWidth="1.1" />
      <path d="M10 0.8v4.2M10 15v4.2M0.8 10h4.2M15 10h4.2" stroke="currentColor" strokeWidth="1.1" />
      <circle cx="10" cy="10" r="1.4" fill="#ff4d5e" />
    </svg>
  );
}

export default function App() {
  const [tab, setTab] = useState<Tab>('assessment');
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
    if (started.current) return;
    started.current = true;
    void start();
  }, [start]);

  const state = error ? 'stopped' : running ? 'running' : scan ? 'complete' : 'idle';

  return (
    <div className="app">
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
          </div>
        </header>
      </div>

      <main className="main">
        {tab === 'assessment' ? (
          <AssessmentView scan={scan} log={log} running={running} error={error} onRun={start} />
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
