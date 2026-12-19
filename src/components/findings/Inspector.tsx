import { useState } from 'react';
import type { Finding } from '../../engine';
import Replay from '../Replay';
import { SeverityChip } from '../ui';

/** Direction A, detail pane. The whole finding, always on screen beside the list. */
export default function Inspector({ finding, index }: { finding: Finding; index: number }) {
  const [copied, setCopied] = useState(false);

  const copyVector = async () => {
    try {
      await navigator.clipboard.writeText(finding.vector);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  };

  return (
    <aside className={`inspector sev-edge-${finding.severity}`}>
      <header className="insp-head">
        <div className="insp-top">
          <span className="insp-idx">{String(index + 1).padStart(2, '0')}</span>
          <span className="insp-score">{finding.score.toFixed(1)}</span>
          <SeverityChip severity={finding.severity} />
        </div>
        <h2 className="insp-title">{finding.title}</h2>
        <p className="insp-meta">
          {finding.ruleId} · {finding.cwe} · OWASP {finding.owasp.id} {finding.owasp.name} · {finding.location}
        </p>
      </header>

      <div className="insp-body">
        <section className="insp-block">
          <span className="block-k">Observed</span>
          <pre className="evidence">{finding.evidence}</pre>
        </section>
        <section className="insp-block">
          <span className="block-k">What it means</span>
          <p>{finding.detail}</p>
        </section>
        <section className="insp-block fix">
          <span className="block-k">Fix</span>
          <p>{finding.remediation}</p>
        </section>
        <section className="insp-block">
          <span className="block-k">CVSS 3.1 base</span>
          <div className="insp-vector">
            <code>{finding.vector}</code>
            <button type="button" className="btn btn-sm btn-ghost" onClick={copyVector}>
              {copied ? 'Copied' : 'Copy'}
            </button>
          </div>
          <p className="insp-conf">confidence {finding.confidence}</p>
        </section>
        {finding.replayable ? <Replay finding={finding} /> : null}
      </div>
    </aside>
  );
}
