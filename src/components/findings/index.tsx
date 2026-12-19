import type { Dir } from '../../directions';
import type { Finding } from '../../engine';
import Board from './Board';
import LedgerRows from './LedgerRows';
import TriageTable from './TriageTable';

export interface FindingsProps {
  dir: Dir;
  findings: Finding[];
  expanded: string | null;
  onToggle: (key: string) => void;
}

/** One engine, three presentations of the same finding list. */
export default function Findings(props: FindingsProps) {
  if (props.dir === 'b') return <LedgerRows findings={props.findings} />;
  if (props.dir === 'c') return <Board findings={props.findings} />;
  return <TriageTable findings={props.findings} expanded={props.expanded} onToggle={props.onToggle} />;
}
