import type { Finding } from '../../engine';
import FindingCard from '../FindingCard';

/**
 * Direction A. The finding list is a queue: one line per finding, ordered by
 * CVSS, with a single inspector open underneath the row it belongs to.
 */
export default function TriageTable({
  findings,
  expanded,
  onToggle,
}: {
  findings: Finding[];
  expanded: string | null;
  onToggle: (key: string) => void;
}) {
  const headerFindings = findings.filter((finding) => finding.ruleId.startsWith('VS-HDR'));
  const appFindings = findings.filter((finding) => !finding.ruleId.startsWith('VS-HDR'));

  const render = (finding: Finding) => {
    const index = findings.indexOf(finding);
    const key = `${finding.ruleId}-${index}`;
    return (
      <FindingCard
        key={key}
        finding={finding}
        index={index}
        open={expanded === key}
        onToggle={() => onToggle(key)}
      />
    );
  };

  return (
    <div className="ftable">
      <div className="ftable-head" aria-hidden="true">
        <span className="ta-r">CVSS</span>
        <span>Finding</span>
        <span>Severity</span>
        <span />
      </div>
      <div className="fgroup">
        <span>In the application</span>
        <span className="fgroup-n">{appFindings.length}</span>
      </div>
      <ol className="frows">{appFindings.map(render)}</ol>
      <div className="fgroup">
        <span>At the hosting edge</span>
        <span className="fgroup-n">{headerFindings.length}</span>
      </div>
      <p className="fgroup-note">
        Response headers come from whatever serves the page. On a static host you cannot set them from the repository,
        which is exactly why they are worth reporting separately instead of padding the app's count.
      </p>
      <ol className="frows">{headerFindings.map(render)}</ol>
    </div>
  );
}
