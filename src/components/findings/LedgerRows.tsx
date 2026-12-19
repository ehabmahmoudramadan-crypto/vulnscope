import { useState } from 'react';
import type { Finding } from '../../engine';
import Replay from '../Replay';

/**
 * Direction B. The finding list is a record: every finding is written out in
 * full, in order, with nothing behind a click. What you see is what prints.
 */
function Record({ finding, index }: { finding: Finding; index: number }) {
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
    <article className={`record sev-edge-${finding.severity}`}>
      <header className="record-head">
        <span className="record-no">{String(index + 1).padStart(2, '0')}</span>
        <span className="record-score">{finding.score.toFixed(1)}</span>
        <span className="record-sev">{finding.severity}</span>
        <h3 className="record-title">{finding.title}</h3>
        <span className="record-conf">confidence {finding.confidence}</span>
      </header>
      <p className="record-meta">
        {finding.ruleId} · {finding.cwe} · OWASP {finding.owasp.id} {finding.owasp.name} · {finding.location}
      </p>

      <div className="record-fields">
        <div className="field">
          <span className="field-k">Observed</span>
          <div className="field-v">
            <pre className="record-evidence">{finding.evidence}</pre>
          </div>
        </div>
        <div className="field">
          <span className="field-k">Assessment</span>
          <div className="field-v">
            <p>{finding.detail}</p>
          </div>
        </div>
        <div className="field">
          <span className="field-k">Remediation</span>
          <div className="field-v">
            <p>{finding.remediation}</p>
          </div>
        </div>
        <div className="field">
          <span className="field-k">CVSS 3.1</span>
          <div className="field-v">
            <div className="record-vector">
              <code>{finding.vector}</code>
              <button type="button" className="btn btn-sm btn-ghost" onClick={copyVector}>
                {copied ? 'Copied' : 'Copy vector'}
              </button>
            </div>
            {finding.replayable ? <Replay finding={finding} /> : null}
          </div>
        </div>
      </div>
    </article>
  );
}

export default function LedgerRows({ findings }: { findings: Finding[] }) {
  const headerFindings = findings.filter((finding) => finding.ruleId.startsWith('VS-HDR'));
  const appFindings = findings.filter((finding) => !finding.ruleId.startsWith('VS-HDR'));

  return (
    <div className="ledger">
      <div className="ledger-group">
        <span>In the application</span>
        <span className="ledger-group-n">{appFindings.length} findings</span>
      </div>
      {appFindings.map((finding) => (
        <Record key={`${finding.ruleId}-${findings.indexOf(finding)}`} finding={finding} index={findings.indexOf(finding)} />
      ))}
      <div className="ledger-group">
        <span>At the hosting edge</span>
        <span className="ledger-group-n">{headerFindings.length} findings</span>
      </div>
      <p className="ledger-note">
        Response headers come from whatever serves the page. On a static host you cannot set them from the repository,
        which is why they are recorded separately rather than folded into the application's count.
      </p>
      {headerFindings.map((finding) => (
        <Record key={`${finding.ruleId}-${findings.indexOf(finding)}`} finding={finding} index={findings.indexOf(finding)} />
      ))}
    </div>
  );
}
