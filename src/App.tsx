import { useCallback, useEffect, useRef, useState } from 'react';
import type { ProgressEvent, ScanResult } from './engine';
import { ALL_RULES, ENGINE_VERSION, runScan } from './engine';
import AssessmentView from './components/AssessmentView';
import ReportView from './components/ReportView';
import ResearchView from './components/ResearchView';

type Tab = 'assessment' | 'report' | 'research';

const TABS: Array<{ id: Tab; label: string; hint: string }> = [
  { id: 'assessment', label: 'Assessment', hint: 'run the checks' },
  { id: 'report', label: 'Report', hint: 'the PDF' },
  { id: 'research', label: 'Research', hint: 'does it work' },
];

function Mark() {
  return (
    <svg className="mark" viewBox="0 0 24 24" width="20" height="20" aria-hidden="true">
      <circle cx="12" cy="12" r="7.25" fill="none" stroke="currentColor" strokeWidth="1.2" />
      <path d="M12 1.5v5M12 17.5v5M1.5 12h5M17.5 12h5" stroke="currentColor" strokeWidth="1.2" />
      <circle cx="12" cy="12" r="1.6" fill="currentColor" />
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

  return (
    <div className="shell">
      <header className="top">
        <a className="brand" href="#assessment" onClick={() => setTab('assessment')}>
          <Mark />
          <span className="brand-name">VulnScope</span>
          <span className="brand-sub">web assessment workbench</span>
        </a>
        <nav className="tabs">
          {TABS.map((item) => (
            <button
              key={item.id}
              type="button"
              className={tab === item.id ? 'tab is-active' : 'tab'}
              onClick={() => setTab(item.id)}
            >
              <span className="tab-label">{item.label}</span>
              <span className="tab-hint">{item.hint}</span>
            </button>
          ))}
        </nav>
        <div className="top-meta">
          <span className="mono">
            engine {ENGINE_VERSION} · {ALL_RULES.length} rules
          </span>
          <span className={running ? 'dot live' : 'dot'} />
        </div>
      </header>

      <main>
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
