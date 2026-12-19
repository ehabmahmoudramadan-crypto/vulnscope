import { useState } from 'react';
import type { Finding, Severity } from '../../engine';
import Replay from '../Replay';

const ORDER: Severity[] = ['critical', 'high', 'medium', 'low'];
const HEAT: Record<Severity, string> = {
  critical: '255, 90, 95',
  high: '255, 149, 80',
  medium: '255, 201, 60',
  low: '94, 169, 255',
};

function heat(severity: Severity, count: number) {
  if (!count) return { background: 'rgba(255,255,255,0.02)', color: 'var(--fg3)' };
  return {
    background: `rgba(${HEAT[severity]}, ${Math.min(0.45, 0.12 + count * 0.07)})`,
    color: 'var(--fg)',
  };
}

function CategoryMatrix({ findings }: { findings: Finding[] }) {
  const rows = new Map<string, { id: string; name: string; counts: Record<Severity, number>; total: number }>();
  for (const finding of findings) {
    const key = finding.owasp.id;
    const row = rows.get(key) ?? {
      id: finding.owasp.id,
      name: finding.owasp.name,
      counts: { critical: 0, high: 0, medium: 0, low: 0 },
      total: 0,
    };
    row.counts[finding.severity] += 1;
    row.total += 1;
    rows.set(key, row);
  }
  const list = [...rows.values()].sort((a, b) => b.total - a.total || a.id.localeCompare(b.id));

  return (
    <section className="board-cat">
      <span className="board-cat-k">Risk by category</span>
      <table className="matrix">
        <thead>
          <tr>
            <th>OWASP</th>
            {ORDER.map((severity) => (
              <th key={severity} className="matrix-sev">
                {severity}
              </th>
            ))}
            <th className="matrix-total">All</th>
          </tr>
        </thead>
        <tbody>
          {list.map((row) => (
            <tr key={row.id}>
              <th className="matrix-cat">
                <span className="mono">{row.id}</span> {row.name}
              </th>
              {ORDER.map((severity) => (
                <td key={severity} style={heat(severity, row.counts[severity])}>
                  {row.counts[severity] || '·'}
                </td>
              ))}
              <td className="matrix-total">{row.total}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

function Card({ finding }: { finding: Finding }) {
  const [open, setOpen] = useState(false);
  const isEdge = finding.ruleId.startsWith('VS-HDR');

  return (
    <li className={`bcard${open ? ' is-open' : ''}`}>
      <button type="button" className="bcard-head" onClick={() => setOpen((value) => !value)} aria-expanded={open}>
        <span className="bcard-score">{finding.score.toFixed(1)}</span>
        <span className="bcard-title">{finding.title}</span>
        <span className="bcard-rule">
          {finding.ruleId}
          {isEdge ? <span className="bcard-tag">edge</span> : null}
        </span>
      </button>
      {open ? (
        <div className="bcard-body">
          <span className="block-k">Observed</span>
          <pre className="evidence">{finding.evidence}</pre>
          <p>{finding.detail}</p>
          <span className="block-k">Fix</span>
          <p>{finding.remediation}</p>
          <div className="bcard-meta">
            <span className="mono">{finding.cwe}</span>
            <span className="mono">{finding.location}</span>
            <span className="mono">conf {finding.confidence}</span>
          </div>
          <code className="bcard-vector">{finding.vector}</code>
          {finding.replayable ? <Replay finding={finding} /> : null}
        </div>
      ) : null}
    </li>
  );
}

/**
 * Direction C. The finding list is a board: severity columns first, so the shape
 * of the risk is legible before any single finding is read.
 */
export default function Board({ findings }: { findings: Finding[] }) {
  return (
    <div className="board">
      <CategoryMatrix findings={findings} />
      <div className="board-cols">
        {ORDER.map((severity) => {
          const group = findings.filter((finding) => finding.severity === severity);
          return (
            <section className={`bcol sev-edge-${severity}`} key={severity}>
              <header className="bcol-head">
                <span className="bcol-sev">{severity}</span>
                <span className="bcol-n">{group.length}</span>
              </header>
              {group.length === 0 ? (
                <p className="bcol-empty">none on this target</p>
              ) : (
                <ul className="bcol-list">
                  {group.map((finding) => (
                    <Card key={`${finding.ruleId}-${finding.location}`} finding={finding} />
                  ))}
                </ul>
              )}
            </section>
          );
        })}
      </div>
    </div>
  );
}
