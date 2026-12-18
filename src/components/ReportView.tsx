import type { ScanResult } from '../engine';
import { downloadJson, downloadPdf } from '../lib/pdf';

export default function ReportView({ scan, onRun }: { scan: ScanResult | null; onRun: () => void }) {
  if (!scan) {
    return (
      <div className="view">
        <div className="panel empty">
          <h2>No report to build yet</h2>
          <p>The report is generated from a completed assessment. Run one first, then come back here for the PDF.</p>
          <button type="button" className="primary" onClick={onRun}>
            Run assessment
          </button>
        </div>
      </div>
    );
  }

  const finished = new Date(scan.finishedAt);
  const passed = scan.checks.filter((check) => check.status === 'pass');

  return (
    <div className="view">
      <div className="brief">
        <div className="brief-copy">
          <p className="eyebrow">Report</p>
          <h1>The deliverable.</h1>
          <p className="lede">
            A four-part PDF built from this run: summary, scope and method, findings with evidence and fixes, and the
            raw response headers in an appendix. Nothing in it is written by hand.
          </p>
        </div>
        <div className="brief-actions">
          <button type="button" className="primary" onClick={() => downloadPdf(scan)}>
            Download PDF
          </button>
          <button type="button" className="ghost" onClick={() => downloadJson(scan)}>
            Download JSON
          </button>
          <p className="hint">A4 · {scan.findings.length} findings · scan {scan.id}</p>
        </div>
      </div>

      <article className="paper">
        <header className="paper-head">
          <div className="paper-brand">
            <span className="paper-mark">VULNSCOPE</span>
            <span className="paper-sub">Web application assessment</span>
          </div>
          <span className="paper-date mono">{finished.toISOString().slice(0, 16).replace('T', ' ')} UTC</span>
        </header>

        <h2 className="paper-title">Assessment report</h2>
        <p className="paper-target mono">{scan.target}</p>
        <p className="paper-meta">
          Scan {scan.id} · {scan.findings.length} findings · highest CVSS {scan.score.max.toFixed(1)} · mean score{' '}
          {scan.score.average.toFixed(1)} · {scan.durationMs} ms · engine {scan.engine.version} with {scan.engine.rules}{' '}
          rules
        </p>

        <h3>1 — Summary</h3>
        <p>
          {scan.score.bySeverity.critical} critical, {scan.score.bySeverity.high} high, {scan.score.bySeverity.medium}{' '}
          medium and {scan.score.bySeverity.low} low findings across {scan.pages.length} pages. OWASP categories touched:{' '}
          {scan.score.owaspCovered.join(', ') || 'none'}.
        </p>
        <p>
          The mean score is the arithmetic mean of every finding's CVSS base score. It sits next to the worst single
          score on purpose: an average alone hides the outlier, and a maximum alone hides the pile.
        </p>

        <h3>2 — Scope and method</h3>
        <p>
          Covered: {scan.pages.map((page) => page.path).join(', ')} and {scan.scripts.length} script resources served
          from the same origin. Response headers came from the live response. Page and script source was parsed in the
          browser. {scan.checks.length} checks ran, {passed.length} passed,{' '}
          {scan.checks.filter((check) => check.status === 'error').length} errored.
        </p>
        <p className="paper-note">
          No request left the scope allowlist. The assessment engine cannot be pointed at another host: the target path
          is fixed in the build and every request is checked against it before it is sent.
        </p>

        <h3>3 — Findings</h3>
        {scan.findings.map((finding, index) => (
          <section key={`${finding.ruleId}-${index}`} className="paper-finding">
            <div className="paper-finding-head">
              <span className="mono paper-num">{String(index + 1).padStart(2, '0')}</span>
              <span className={`paper-score paper-${finding.severity}`}>{finding.score.toFixed(1)}</span>
              <h4>{finding.title}</h4>
            </div>
            <p className="paper-meta">
              {finding.ruleId} · {finding.cwe} · OWASP {finding.owasp.id} {finding.owasp.name} · {finding.location} ·
              confidence {finding.confidence}
            </p>
            <p className="paper-label">Observed</p>
            <pre className="paper-evidence">{finding.evidence}</pre>
            <p>{finding.detail}</p>
            <p className="paper-label">Fix</p>
            <p>{finding.remediation}</p>
            <p className="paper-meta mono">{finding.vector}</p>
          </section>
        ))}

        <h3>Appendix A — response headers as served</h3>
        <table className="paper-table">
          <tbody>
            {(scan.pages[0]?.headers ?? []).map((header) => (
              <tr key={header.name}>
                <th className="mono">{header.name}</th>
                <td className="mono">{header.value}</td>
              </tr>
            ))}
          </tbody>
        </table>

        <h3>Appendix B — artefact probes</h3>
        <table className="paper-table">
          <tbody>
            {scan.resources.map((probe) => (
              <tr key={probe.path}>
                <th className="mono">{probe.path}</th>
                <td>
                  {probe.status || 'error'} — {probe.note}
                </td>
              </tr>
            ))}
          </tbody>
        </table>

        <h3>Appendix C — checks that passed</h3>
        <ul className="paper-passed">
          {passed.map((check) => (
            <li key={check.id}>
              <span className="mono">{check.id}</span> {check.title}
            </li>
          ))}
        </ul>
      </article>
    </div>
  );
}
