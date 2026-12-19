import type { ProgressEvent, ScanResult } from '../engine';
import ConsoleAssessment from '../views/ConsoleAssessment';

export default function AssessmentView({
  scan,
  log,
  running,
  error,
  onRun,
}: {
  scan: ScanResult | null;
  log: ProgressEvent[];
  running: boolean;
  error: string | null;
  onRun: () => void;
}) {
  return <ConsoleAssessment scan={scan} log={log} running={running} error={error} onRun={onRun} />;
}
