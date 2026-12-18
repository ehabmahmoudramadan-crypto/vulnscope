import { useRef, useState } from 'react';
import type { Finding } from '../engine';
import { BASE } from '../engine/scanner';
import { RuleId, SeverityTag } from './ui';

const PROOF_PAYLOAD = '<img src=x onerror="document.title=\'VS-PROOF\'">';

function ExploitReplay({ finding }: { finding: Finding }) {
  const [state, setState] = useState<'idle' | 'running' | 'confirmed' | 'blocked'>('idle');
  const frame = useRef<HTMLIFrameElement>(null);

  const replay = () => {
    setState('running');
    if (!frame.current) return;
    const encoded = encodeURIComponent(PROOF_PAYLOAD);
    frame.current.src =
      finding.ruleId === 'VS-DOM-02'
        ? `${BASE}demo/legacy/report.html?quarter=${encoded}`
        : `${BASE}demo/index.html#${encoded}`;
  };

  const readBack = () => {
    window.setTimeout(() => {
      try {
        const title = frame.current?.contentDocument?.title || '';
        setState(title === 'VS-PROOF' ? 'confirmed' : 'blocked');
      } catch {
        setState('blocked');
      }
    }, 450);
  };

  return (
    <div className="replay">
      <div className="replay-head">
        <span className="eyebrow">Evidence</span>
        <p>
          The finding above is a reading of the source. This replays it against the bundled demo page in a sandboxed
          frame and reads back whether the payload executed.
        </p>
      </div>
      <div className="replay-actions">
        <button type="button" className="ghost" onClick={replay} disabled={state === 'running'}>
          {state === 'running' ? 'Replaying…' : 'Replay payload'}
        </button>
        <code className="payload">{PROOF_PAYLOAD}</code>
      </div>
      {state === 'confirmed' ? (
        <p className="replay-result ok">
          Confirmed. The injected handler ran in the demo page's origin and changed its document title to
          <code> VS-PROOF</code>. That is a real cross-site scripting primitive, not a pattern match.
        </p>
      ) : null}
      {state === 'blocked' ? (
        <p className="replay-result warn">
          The payload did not take effect. The demo page may have changed since this rule was written, which would make
          this finding stale. Re-read the source before trusting it.
        </p>
      ) : null}
      <iframe
        ref={frame}
        className="replay-frame"
        title="Bundled demo target, sandboxed"
        sandbox="allow-scripts allow-same-origin"
        onLoad={readBack}
      />
    </div>
  );
}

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
    <li className={`finding finding-${finding.severity}${open ? ' is-open' : ''}`}>
      <button type="button" className="finding-head" onClick={onToggle} aria-expanded={open}>
        <span className="finding-index">{String(index + 1).padStart(2, '0')}</span>
        <span className="finding-title">
          {finding.title}
          <span className="finding-sub">
            <RuleId finding={finding} /> · {finding.location}
          </span>
        </span>
        <SeverityTag severity={finding.severity} score={finding.score} />
        <span className={`chev${open ? ' up' : ''}`} aria-hidden="true" />
      </button>

      {open ? (
        <div className="finding-body">
          <div className="evidence">
            <span className="eyebrow">Observed</span>
            <pre>{finding.evidence}</pre>
          </div>
          <p>{finding.detail}</p>
          <div className="fix">
            <span className="eyebrow">Fix</span>
            <p>{finding.remediation}</p>
          </div>
          <div className="finding-foot">
            <button type="button" className="ghost tiny" onClick={copyVector}>
              {copied ? 'Vector copied' : 'Copy CVSS vector'}
            </button>
            <code className="vector">{finding.vector}</code>
            <span className="confidence">confidence: {finding.confidence}</span>
          </div>
          {finding.replayable ? <ExploitReplay finding={finding} /> : null}
        </div>
      ) : null}
    </li>
  );
}
