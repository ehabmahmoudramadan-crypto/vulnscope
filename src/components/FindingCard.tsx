import { useState } from 'react';
import type { Finding } from '../engine';
import Replay from './Replay';
import { SeverityChip } from './ui';

export default function FindingCard({
  finding,
  index,
  open,
  onToggle,
}: {
  finding: Finding;
  index: number;
  open: boolean;
  onToggle: () => void;
}) {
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
    <li className={`frow-wrap sev-edge-${finding.severity}${open ? ' is-open' : ''}`}>
      <button type="button" className="frow" onClick={onToggle} aria-expanded={open}>
        <span className="frow-rail" aria-hidden="true" />
        <span className="fscore">{finding.score.toFixed(1)}</span>
        <span className="fmain">
          <span className="ftitle">{finding.title}</span>
          <span className="fsub">
            {finding.ruleId} · {finding.cwe} · {finding.location}
          </span>
        </span>
        <span className="fsev">
          <SeverityChip severity={finding.severity} />
        </span>
        <span className={`chev${open ? ' up' : ''}`} aria-hidden="true" />
      </button>

      {open ? (
        <div className="fdetail">
          <div className="fdetail-main">
            <div className="block">
              <span className="block-k">Observed</span>
              <pre className="evidence">{finding.evidence}</pre>
            </div>
            <div className="block">
              <span className="block-k">What it means</span>
              <p>{finding.detail}</p>
            </div>
            <div className="block fix">
              <span className="block-k">Fix</span>
              <p>{finding.remediation}</p>
            </div>
          </div>

          <aside className="fdetail-side">
            <dl className="meta">
              <div>
                <dt>Rule</dt>
                <dd className="mono">{finding.ruleId}</dd>
              </div>
              <div>
                <dt>CWE</dt>
                <dd className="mono">{finding.cwe}</dd>
              </div>
              <div>
                <dt>OWASP</dt>
                <dd className="mono">
                  {finding.owasp.id} {finding.owasp.name}
                </dd>
              </div>
              <div>
                <dt>Location</dt>
                <dd className="mono">{finding.location}</dd>
              </div>
              <div>
                <dt>Confidence</dt>
                <dd className="mono">{finding.confidence}</dd>
              </div>
            </dl>
            <div className="vector">
              <span className="block-k">CVSS 3.1 base</span>
              <code>{finding.vector}</code>
              <button type="button" className="btn btn-sm btn-ghost" onClick={copyVector}>
                {copied ? 'Copied' : 'Copy vector'}
              </button>
            </div>
            {finding.replayable ? <Replay finding={finding} /> : null}
          </aside>
        </div>
      ) : null}
    </li>
  );
}
