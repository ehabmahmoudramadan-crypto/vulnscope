import { useRef, useState } from 'react';
import type { Finding } from '../engine';
import { BASE } from '../engine/scanner';

const PROOF_PAYLOAD = '<img src=x onerror="document.title=\'VS-PROOF\'">';

/**
 * Runs the payload the finding describes against the bundled demo page in a
 * sandboxed frame and reads back whether it executed. Shared by every direction
 * so the proof is the same mechanism whichever layout is on screen.
 */
export default function Replay({ finding }: { finding: Finding }) {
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
      <span className="block-k">Replay</span>
      <p className="replay-note">
        The finding is a reading of the source. This runs the payload against the bundled demo page in a sandboxed frame
        and reads back whether it executed.
      </p>
      <code className="payload">{PROOF_PAYLOAD}</code>
      <button type="button" className="btn btn-sm" onClick={replay} disabled={state === 'running'}>
        {state === 'running' ? 'Replaying…' : 'Replay payload'}
      </button>
      {state === 'confirmed' ? (
        <p className="replay-result ok">
          Confirmed. The handler ran in the demo page's origin and set its document title to <code>VS-PROOF</code>. A
          real cross-site scripting primitive, not a pattern match.
        </p>
      ) : null}
      {state === 'blocked' ? (
        <p className="replay-result warn">
          The payload did not take effect. The demo page may have changed since this rule was written, which would make
          the finding stale. Re-read the source before trusting it.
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
