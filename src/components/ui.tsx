import type { CheckOutcome, Finding, Severity } from '../engine';

export function SeverityTag({ severity, score }: { severity: Severity; score?: number }) {
  return (
    <span className={`sev sev-${severity}`}>
      {severity}
      {typeof score === 'number' ? <span className="sev-score">{score.toFixed(1)}</span> : null}
    </span>
  );
}

export function ScoreBar({ score }: { score: number }) {
  const cells = Array.from({ length: 10 }, (_, index) => index + 1);
  return (
    <div className="scorebar" aria-hidden="true">
      {cells.map((cell) => (
        <span key={cell} className={score >= cell - 0.5 ? 'cell on' : 'cell'} />
      ))}
    </div>
  );
}

export function RuleId({ finding }: { finding: Finding }) {
  return (
    <span className="ruleid">
      {finding.ruleId} · {finding.cwe} · {finding.owasp.id}
    </span>
  );
}

export function CheckTable({ checks }: { checks: CheckOutcome[] }) {
  const groups: Record<string, CheckOutcome[]> = { fail: [], pass: [], error: [], skipped: [] };
  for (const check of checks) groups[check.status].push(check);
  return (
    <table className="checks">
      <thead>
        <tr>
          <th>Rule</th>
          <th>Check</th>
          <th>Result</th>
          <th className="num">ms</th>
        </tr>
      </thead>
      <tbody>
        {['fail', 'error', 'pass', 'skipped'].flatMap((status) =>
          groups[status].map((check) => (
            <tr key={check.id} className={`check-${check.status}`}>
              <td className="mono">{check.id}</td>
              <td>{check.title}</td>
              <td>
                <span className={`status status-${check.status}`}>{check.status}</span>
                <span className="check-detail">{check.detail}</span>
              </td>
              <td className="num mono">{check.ms}</td>
            </tr>
          )),
        )}
      </tbody>
    </table>
  );
}
