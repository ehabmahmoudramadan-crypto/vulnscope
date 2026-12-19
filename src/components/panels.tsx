import { useMemo } from 'react';
import type { ReactNode } from 'react';
import Counter from './Counter';
import type { ProgressEvent, ScanResult, Severity } from '../engine';
import { HEADER_RULES } from '../engine';
import groundTruth from '../data/demo-ground-truth.json';
import tls from '../data/tls-observation.json';

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low'];
export const GLYPH: Record<Severity, string> = { critical: '◆', high: '▲', medium: '●', low: '▪' };
export const SEV_INK: Record<Severity, string> = {
  critical: 'var(--crit)',
  high: 'var(--high)',
  medium: 'var(--med)',
  low: 'var(--low)',
};

export function SeverityLegend({ scan }: { scan: ScanResult }) {
  return (
    <ul className="legend">
      {SEVERITY_ORDER.map((severity) => (
        <li key={severity} style={{ color: SEV_INK[severity] }}>
          <span className="legend-glyph">{GLYPH[severity]}</span>
          <span className="legend-n">
            <Counter value={scan.score.bySeverity[severity]} duration={620} />
          </span>
          <span className="legend-k">{severity}</span>
        </li>
      ))}
    </ul>
  );
}

export function RunFacts({ scan }: { scan: ScanResult }) {
  const facts: Array<{ k: string; node: ReactNode }> = [
    { k: 'Findings', node: <Counter value={scan.findings.length} duration={560} /> },
    { k: 'Highest', node: <Counter value={scan.score.max} decimals={1} duration={700} /> },
    { k: 'Mean', node: <Counter value={scan.score.average} decimals={1} duration={760} /> },
    { k: 'Checks', node: <Counter value={scan.checks.length} duration={600} /> },
    { k: 'Duration', node: <><Counter value={scan.durationMs} duration={640} /> ms</> },
    { k: 'Run', node: <>{scan.id}</> },
  ];
  return (
    <ul className="facts">
      {facts.map((fact) => (
        <li key={fact.k}>
          <span className="fact-k">{fact.k}</span>
          <span className="fact-v">{fact.node}</span>
        </li>
      ))}
    </ul>
  );
}

export function ScopePanel({ scan }: { scan: ScanResult | null }) {
  const allowlist = scan?.scope.allowlist ?? ['demo/index.html', 'demo/login.html', 'demo/legacy/report.html'];
  return (
    <div className="panel-block">
      <h2 className="panel-k">Scope</h2>
      <p className="panel-note">
        The engine refuses any request that does not resolve under the demo target. There is no host field to type into,
        and no way to point it at a site you do not own.
      </p>
      <ul className="scope-list">
        {allowlist.map((entry) => (
          <li key={entry}>{entry}</li>
        ))}
      </ul>
      <p className="panel-note small">
        Artefact probes: <span className="mono">app.js.map</span>, <span className="mono">app.js.bak</span>,{' '}
        <span className="mono">legacy/report.html.old</span>
      </p>
    </div>
  );
}

export function TransportPanel() {
  return (
    <div className="panel-block">
      <h2 className="panel-k">Transport · probed server-side</h2>
      <p className="panel-note">
        A browser cannot report the negotiated protocol, cipher or certificate. This came from a real handshake made by{' '}
        <span className="mono">research/tls-probe.py</span>, captured{' '}
        <span className="mono">{tls.observed_at.slice(0, 10)}</span>.
      </p>
      <ul className="kv">
        <li>
          <span>Protocol</span>
          <span>{tls.protocol}</span>
        </li>
        <li>
          <span>Cipher</span>
          <span>{tls.cipher}</span>
        </li>
        <li>
          <span>Issuer</span>
          <span>{tls.issuer.commonName}</span>
        </li>
        <li>
          <span>Valid until</span>
          <span>{tls.not_after}</span>
        </li>
        <li>
          <span>Days left</span>
          <span>{tls.days_to_expiry}</span>
        </li>
      </ul>
      <p className="panel-note small">
        Host <span className="mono">{tls.host}</span>. The handshake is host-level, so it describes the transport the
        demo target is served over rather than the path itself.
      </p>
    </div>
  );
}

export function LogPanel({ log, running }: { log: ProgressEvent[]; running: boolean }) {
  return (
    <div className="panel-block">
      <h2 className="panel-k">Run log</h2>
      {log.length === 0 && !running ? (
        <p className="panel-note">Nothing yet. The log fills as each request and check completes.</p>
      ) : (
        <ol className="log">
          {log.map((event, index) => (
            <li key={index} className={`log-${event.level}`}>
              <span className="log-msg">{event.message}</span>
            </li>
          ))}
          {running ? <li className="log-live">working…</li> : null}
        </ol>
      )}
    </div>
  );
}

export function useCoverage(scan: ScanResult) {
  return useMemo(() => {
    const planted = groundTruth.planted.map((item) => item.ruleId);
    const found = new Set(scan.findings.map((finding) => finding.ruleId));
    const covered = planted.filter((ruleId) => found.has(ruleId));
    const missed = planted.filter((ruleId) => !found.has(ruleId));
    const headerRules = new Set(HEADER_RULES.map((rule) => rule.id));
    const unexpected = [...found].filter((ruleId) => !planted.includes(ruleId) && !headerRules.has(ruleId));
    return { planted, covered, missed, unexpected };
  }, [scan]);
}

export function CoverageTable({ scan }: { scan: ScanResult }) {
  const { planted, covered, missed, unexpected } = useCoverage(scan);
  return (
    <div className="cov">
      <div className="cov-cell">
        <span className="cov-k">Found</span>
        <span className="cov-big">
          <Counter value={covered.length} duration={560} />
          <span>/{planted.length}</span>
        </span>
        <ul className="cov-list ok">
          {covered.map((ruleId, index) => (
            <li key={ruleId} style={{ animationDelay: `${index * 26}ms` }}>
              {ruleId}
            </li>
          ))}
        </ul>
      </div>
      <div className="cov-cell">
        <span className="cov-k">Planted, not found</span>
        {missed.length === 0 ? (
          <p className="cov-empty">None. Every planted weakness was reported.</p>
        ) : (
          <ul className="cov-list warn">
            {missed.map((ruleId) => (
              <li key={ruleId}>{ruleId}</li>
            ))}
          </ul>
        )}
      </div>
      <div className="cov-cell">
        <span className="cov-k">Outside the planted list</span>
        {unexpected.length === 0 ? (
          <p className="cov-empty">None. Header findings describe the hosting edge and are listed separately.</p>
        ) : (
          <ul className="cov-list warn">
            {unexpected.map((ruleId) => (
              <li key={ruleId}>{ruleId}</li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
