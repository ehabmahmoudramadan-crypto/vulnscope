import { useRef } from 'react';
import type { KeyboardEvent } from 'react';
import type { Finding } from '../../engine';

/**
 * Direction A, master pane. One line per finding, ordered by CVSS, with the
 * severity carried by a rail and the score rather than a badge on every row.
 */
export default function FindingsList({
  findings,
  selected,
  onSelect,
}: {
  findings: Finding[];
  selected: string | null;
  onSelect: (key: string) => void;
}) {
  const order = findings.map((finding, index) => `${finding.ruleId}-${index}`);
  const buttons = useRef<Record<string, HTMLButtonElement | null>>({});

  const move = (key: string, delta: number) => {
    const at = order.indexOf(key);
    const next = order[Math.max(0, Math.min(order.length - 1, at + delta))];
    if (next && next !== key) {
      onSelect(next);
      buttons.current[next]?.focus();
    }
  };

  const onKeyDown = (key: string) => (event: KeyboardEvent<HTMLButtonElement>) => {
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      move(key, 1);
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      move(key, -1);
    } else if (event.key === 'Home') {
      event.preventDefault();
      move(key, -order.length);
    } else if (event.key === 'End') {
      event.preventDefault();
      move(key, order.length);
    }
  };

  const headerFindings = findings.filter((finding) => finding.ruleId.startsWith('VS-HDR'));
  const appFindings = findings.filter((finding) => !finding.ruleId.startsWith('VS-HDR'));

  const row = (finding: Finding) => {
    const index = findings.indexOf(finding);
    const key = `${finding.ruleId}-${index}`;
    return (
      <li key={key} className={`sev-edge-${finding.severity}`}>
        <button
          type="button"
          ref={(element) => {
            buttons.current[key] = element;
          }}
          className={`fitem${selected === key ? ' is-on' : ''}`}
          onClick={() => onSelect(key)}
          onKeyDown={onKeyDown(key)}
          aria-current={selected === key}
        >
          <span className="fitem-rail" aria-hidden="true" />
          <span className="fitem-score">{finding.score.toFixed(1)}</span>
          <span className="fitem-main">
            <span className="fitem-title">{finding.title}</span>
            <span className="fitem-sub">
              {finding.ruleId} · {finding.location}
            </span>
          </span>
        </button>
      </li>
    );
  };

  return (
    <ol className="flist">
      <li className="flist-group">
        <span>In the application</span>
        <span className="flist-group-n">{appFindings.length}</span>
      </li>
      {appFindings.map(row)}
      <li className="flist-group">
        <span>At the hosting edge</span>
        <span className="flist-group-n">{headerFindings.length}</span>
      </li>
      {headerFindings.map(row)}
    </ol>
  );
}
