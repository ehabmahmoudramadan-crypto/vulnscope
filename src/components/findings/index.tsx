import type { Dir } from '../../directions';
import type { Finding } from '../../engine';
import TriageTable from './TriageTable';

export interface FindingsProps {
  dir: Dir;
  findings: Finding[];
  expanded: string | null;
  onToggle: (key: string) => void;
}

/** One engine, three presentations of the same finding list. */
export default function Findings(props: FindingsProps) {
  return <TriageTable findings={props.findings} expanded={props.expanded} onToggle={props.onToggle} />;
}
