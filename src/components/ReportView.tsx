import type { ScanResult, Severity } from '../engine';
import { downloadJson, downloadPdf } from '../lib/pdf';
import PageHead from './PageHead';
import { Section } from './ui';

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low'];

export default function ReportView({ scan, onRun }: { scan: ScanResult | null; onRun: () => void }) {
  if (!scan) {
    return (
      <Section
        title="No report yet"
        meta="a report is generated from a run"
        note="The PDF and the JSON are both built from a completed assessment. Run one first and this page fills with it."
      >
        <button type="button" className="btn btn-primary" onClick={onRun}>
          Run assessment
        </button>
      </Section>
    );
  }

  const finished = new Date(scan.finishedAt);
  const passed = scan.checks.filter((check) => check.status === 'pass');

  return (
    <>
      <PageHead
        eyebrow="Report"
        title="The deliverable"
        sub={`A four-part PDF built from this run: summary, scope and method, every finding with its evidence and fix, and the raw response headers in an appendix. Nothing in it is written by hand. ${scan.findings.length} findings · scan ${scan.id}.`}
        actions={
          <>
            <button type="button" className="btn" onClick={() => downloadJson(scan)}>
              Download JSON
            </button>
            <button type="button" className="btn btn-primary" onClick={() => downloadPdf(scan)}>
              Download PDF
            </button>
          </>
        }
      />
      <div className="sheet-wrap">
        <article className="sheet">
          <header className="sheet-head">
            <span className="sheet-brand">VULNSCOPE</span>
            <span className="sheet-sub">Web application assessment</span>
            <span className="sheet-date">{finished.toISOString().slice(0, 16).replace('T', ' ')} UTC</span>
          </header>

          <h1 className="sheet-title">Assessment report</h1>
          <p className="sheet-target">{scan.target}</p>
          <p className="sheet-meta">
            Scan {scan.id} · engine {scan.engine.version} with {scan.engine.rules} rules · {scan.durationMs} ms ·{' '}
            {scan.pages.length} pages · {scan.scripts.length} scripts
          </p>

          <h2 className="sheet-h2">
            <span className="sheet-n">01</span> Summary
          </h2>
          <div className="sheet-band">
            {SEVERITIES.map((severity) => (
              <div className={`sheet-band-cell sev-b-${severity}`} key={severity}>
                <span className="sheet-band-n">{scan.score.bySeverity[severity]}</span>
                <span className="sheet-band-k">{severity}</span>
              </div>
            ))}
          </div>
          <p>
            {scan.findings.length} findings across {scan.pages.length} pages, highest CVSS 3.1 base score{' '}
            {scan.score.max.toFixed(1)} and a mean of {scan.score.average.toFixed(1)}. OWASP categories touched:{' '}
            {scan.score.owaspCovered.join(', ') || 'none'}.
          </p>
          <p className="sheet-note">
            The mean is the arithmetic mean of every finding's base score. It sits next to the worst single score on
            purpose: an average alone hides the outlier, and a maximum alone hides the pile.
          </p>

          <h2 className="sheet-h2">
            <span className="sheet-n">02</span> Scope and method
          </h2>
          <p>
            Covered: {scan.pages.map((page) => page.path).join(', ')}, plus {scan.scripts.length} script resources served
            from the same origin. Response headers came from the live response; page and script source was parsed in the
            browser. {scan.checks.length} checks ran, {passed.length} passed,{' '}
            {scan.checks.filter((check) => check.status === 'error').length} errored.
          </p>
          <p className="sheet-note">
            No request left the scope allowlist. The engine cannot be pointed at another host: the target path is fixed
            in the build and every request is checked against it before it is sent.
          </p>

          <h2 className="sheet-h2">
            <span className="sheet-n">03</span> Findings
          </h2>
          {scan.findings.map((finding, index) => (
            <section className={`sheet-finding sev-b-${finding.severity}`} key={`${finding.ruleId}-${index}`}>
              <div className="sheet-finding-head">
                <span className="sheet-idx">{String(index + 1).padStart(2, '0')}</span>
                <span className="sheet-score">{finding.score.toFixed(1)}</span>
                <span className="sheet-sev">{finding.severity}</span>
                <h3>{finding.title}</h3>
              </div>
              <p className="sheet-finding-meta">
                {finding.ruleId} · {finding.cwe} · OWASP {finding.owasp.id} {finding.owasp.name} · {finding.location} ·
                confidence {finding.confidence}
              </p>
              <p className="sheet-label">Observed</p>
              <pre className="sheet-evidence">{finding.evidence}</pre>
              <p>{finding.detail}</p>
              <p className="sheet-label">Fix</p>
              <p>{finding.remediation}</p>
              <p className="sheet-vector">CVSS 3.1 {finding.vector}</p>
            </section>
          ))}

          <h2 className="sheet-h2">
            <span className="sheet-n">A</span> Response headers as served
          </h2>
          <table className="sheet-table">
            <tbody>
              {(scan.pages[0]?.headers ?? []).map((header) => (
                <tr key={header.name}>
                  <th>{header.name}</th>
                  <td>{header.value}</td>
                </tr>
              ))}
            </tbody>
          </table>

          <h2 className="sheet-h2">
            <span className="sheet-n">B</span> Artefact probes
          </h2>
          <table className="sheet-table">
            <tbody>
              {scan.resources.map((probe) => (
                <tr key={probe.path}>
                  <th>{probe.path}</th>
                  <td>
                    {probe.status || 'error'} — {probe.note}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          <h2 className="sheet-h2">
            <span className="sheet-n">C</span> Checks that passed
          </h2>
          <ul className="sheet-passed">
            {passed.map((check) => (
              <li key={check.id}>
                <span>{check.id}</span> {check.title}
              </li>
            ))}
          </ul>
        </article>
      </div>
    </>
  );
}
