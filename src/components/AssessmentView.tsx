import type { ProgressEvent, ScanResult } from '../engine';
import type { Dir } from '../directions';
import { downloadPdf } from '../lib/pdf';
import BoardAssessment from '../views/BoardAssessment';
import ConsoleAssessment from '../views/ConsoleAssessment';
import DocumentAssessment from '../views/DocumentAssessment';

export default function AssessmentView({
  scan,
  log,
  running,
  error,
  onRun,
  dir,
}: {
  scan: ScanResult | null;
  log: ProgressEvent[];
  running: boolean;
  error: string | null;
  onRun: () => void;
  dir: Dir;
}) {
  if (dir === 'b') {
    return (
      <DocumentAssessment
        scan={scan}
        log={log}
        running={running}
        error={error}
        onRun={onRun}
        onExport={() => {
          if (scan) downloadPdf(scan);
        }}
      />
    );
  }
  if (dir === 'c') {
    return <BoardAssessment scan={scan} log={log} running={running} error={error} onRun={onRun} />;
  }
  return <ConsoleAssessment scan={scan} log={log} running={running} error={error} onRun={onRun} />;
}
