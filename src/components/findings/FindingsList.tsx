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
  const headerFindings = findings.filter((finding) => finding.ruleId.startsWith('VS-HDR'));
  const appFindings = findings.filter((finding) => !finding.ruleId.startsWith('VS-HDR'));

  const row = (finding: Finding) => {
    const index = findings.indexOf(finding);
    const key = `${finding.ruleId}-${index}`;
    return (
      <li key={key} className={`sev-edge-${finding.severity}`}>
        <button
          type="button"
          className={`fitem${selected === key ? ' is-on' : ''}`}
          onClick={() => onSelect(key)}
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
