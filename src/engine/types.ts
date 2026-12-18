export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type Confidence = 'high' | 'medium' | 'low';

export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  score: number;
  vector: string;
  owasp: { id: string; name: string };
  cwe: string;
  confidence: Confidence;
  location: string;
  evidence: string;
  detail: string;
  remediation: string;
  page: string;
  replayable: boolean;
}

export interface CheckOutcome {
  id: string;
  title: string;
  status: 'pass' | 'fail' | 'error' | 'skipped';
  detail: string;
  ms: number;
}

export interface HeaderRecord {
  name: string;
  value: string;
}

export interface PageProbe {
  path: string;
  url: string;
  status: number;
  ok: boolean;
  contentType: string;
  bytes: number;
  ms: number;
  headers: HeaderRecord[];
  html: string;
}

export interface ScriptProbe {
  url: string;
  path: string;
  sameOrigin: boolean;
  hasIntegrity: boolean;
  status: number;
  bytes: number;
  source: string | null;
}

export interface ResourceProbe {
  path: string;
  status: number;
  note: string;
}

export interface RiskSummary {
  max: number;
  average: number;
  bySeverity: Record<Severity, number>;
  owaspCovered: string[];
}

export interface ScanResult {
  id: string;
  target: string;
  origin: string;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  pages: PageProbe[];
  scripts: ScriptProbe[];
  resources: ResourceProbe[];
  findings: Finding[];
  checks: CheckOutcome[];
  score: RiskSummary;
  engine: { rules: number; version: string };
  scope: { allowlist: string[]; refused: number; note: string };
}

export interface ProgressEvent {
  at: number;
  phase: 'scope' | 'fetch' | 'analyze' | 'score' | 'done' | 'error';
  message: string;
  level: 'info' | 'pass' | 'fail' | 'warn';
}
