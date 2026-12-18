import { useMemo, useState } from 'react';
import type { ProgressEvent, ScanResult } from '../engine';
import { ALL_RULES, CONTENT_RULES, HEADER_RULES } from '../engine';
import groundTruth from '../data/demo-ground-truth.json';
import tls from '../data/tls-observation.json';
import FindingCard from './FindingCard';
import { CheckTable, ScoreBar, SeverityTag } from './ui';

function ScopeCard({ scan }: { scan: ScanResult | null }) {
  const allowlist = scan?.scope.allowlist ?? ['demo/index.html', 'demo/login.html', 'demo/legacy/report.html'];
  return (
    <section className="side-card">
      <h2 className="side-title">Scope</h2>
      <p className="side-note">
        The engine refuses any request that does not resolve under the demo target. There is no host field to type into,
        and no way to point it at a site you do not own.
      </p>
      <ul className="scope-list">
        {allowlist.map((entry) => (
          <li key={entry} className="mono">
            {entry}
          </li>
        ))}
      </ul>
      <p className="side-note small">
        Artefact probes: <span className="mono">app.js.map</span>, <span className="mono">app.js.bak</span>,{' '}
        <span className="mono">legacy/report.html.old</span>
      </p>
    </section>
  );
}

function TransportCard() {
  return (
    <section className="side-card">
      <h2 className="side-title">Transport, probed server-side</h2>
      <p className="side-note">
        A browser cannot report the negotiated protocol, cipher or certificate. This came from a real handshake made by
        <span className="mono"> research/tls-probe.py</span>, captured on{' '}
        <span className="mono">{tls.observed_at.slice(0, 10)}</span>.
      </p>
      <ul className="kv">
        <li>
          <span>Protocol</span>
          <span className="mono">{tls.protocol}</span>
        </li>
        <li>
          <span>Cipher</span>
          <span className="mono">{tls.cipher}</span>
        </li>
        <li>
          <span>Issuer</span>
          <span className="mono">{tls.issuer.commonName}</span>
        </li>
        <li>
          <span>Valid until</span>
          <span className="mono">{tls.not_after}</span>
        </li>
        <li>
          <span>Days left</span>
          <span className="mono">{tls.days_to_expiry}</span>
        </li>
      </ul>
      <p className="side-note small">
        Host <span className="mono">{tls.host}</span>. The handshake is host-level, so it describes the transport the
        demo target is served over rather than the path itself.
      </p>
    </section>
  );
}

function LogCard({ log, running }: { log: ProgressEvent[]; running: boolean }) {
  return (
    <section className="side-card">
      <h2 className="side-title">Run log</h2>
      {log.length === 0 && !running ? (
        <p className="side-note">Nothing yet. The log fills as each request and check completes.</p>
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
    </section>
  );
}

function Coverage({ scan }: { scan: ScanResult }) {
  const planted = useMemo(() => groundTruth.planted.map((item) => item.ruleId), []);
  const found = new Set(scan.findings.map((finding) => finding.ruleId));
  const covered = planted.filter((ruleId) => found.has(ruleId));
  const missed = planted.filter((ruleId) => !found.has(ruleId));
  const headerRules = new Set(HEADER_RULES.map((rule) => rule.id));
  const unexpected = [...found].filter((ruleId) => !planted.includes(ruleId) && !headerRules.has(ruleId));

  return (
    <section className="panel coverage">
      <div className="panel-head">
        <h2>Against the planted list</h2>
        <span className="panel-meta">
          {covered.length}/{planted.length} planted weaknesses found
        </span>
      </div>
      <p className="panel-note">
        Before the rules existed, every weakness in the demo target was written down in{' '}
        <span className="mono">src/data/demo-ground-truth.json</span>. This compares the run against that list, so a
        finding outside it is visible instead of being buried in the count.
      </p>
      <div className="coverage-grid">
        <div>
          <span className="eyebrow">Found</span>
          <ul className="mono-list ok">
            {covered.map((ruleId) => (
              <li key={ruleId}>{ruleId}</li>
            ))}
          </ul>
        </div>
        <div>
          <span className="eyebrow">Planted, not found</span>
          {missed.length === 0 ? (
            <p className="muted">None. Every planted weakness was reported.</p>
          ) : (
            <ul className="mono-list warn">
              {missed.map((ruleId) => (
                <li key={ruleId}>{ruleId}</li>
              ))}
            </ul>
          )}
        </div>
        <div>
          <span className="eyebrow">Outside the planted list</span>
          {unexpected.length === 0 ? (
            <p className="muted">None. Header findings describe the hosting edge and are listed separately.</p>
          ) : (
            <ul className="mono-list warn">
              {unexpected.map((ruleId) => (
                <li key={ruleId}>{ruleId}</li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </section>
  );
}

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
  const [openId, setOpenId] = useState<string | null>(null);
  const findings = scan?.findings ?? [];
  const headerFindings = findings.filter((finding) => finding.ruleId.startsWith('VS-HDR'));
  const appFindings = findings.filter((finding) => !finding.ruleId.startsWith('VS-HDR'));
  const firstApp = appFindings[0] ?? findings[0];
  const expanded = openId ?? (firstApp ? `${firstApp.ruleId}-${findings.indexOf(firstApp)}` : null);

  return (
    <div className="view">
      <div className="brief">
        <div className="brief-copy">
          <p className="eyebrow">Assessment</p>
          <h1>
            One target.
            <br />
            Every check shown.
          </h1>
          <p className="lede">
            VulnScope assesses the demo application bundled in this repository: a small invoicing front end with
            weaknesses left in on purpose. It reads the live response, parses the shipped source, scores what it finds
            with CVSS 3.1 and shows the evidence for each one.
          </p>
        </div>
        <div className="brief-actions">
          <button type="button" className="primary" onClick={onRun} disabled={running}>
            {running ? 'Assessing…' : scan ? 'Run again' : 'Run assessment'}
          </button>
          <p className="hint">
            {ALL_RULES.length} rules · {HEADER_RULES.length} on the response, {CONTENT_RULES.length} on the source.
            Nothing leaves your browser.
          </p>
        </div>
      </div>

      {error ? (
        <div className="panel error-panel">
          <h2>The assessment stopped</h2>
          <p>{error}</p>
          <p className="panel-note">
            The demo target is served from the same path as this page. If the path is wrong, every request 404s and
            there is nothing to assess. Check the browser network panel for the failing request before changing a rule.
          </p>
          <button type="button" className="ghost" onClick={onRun}>
            Try again
          </button>
        </div>
      ) : null}

      <div className="layout">
        <div className="col-main">
          {scan ? (
            <>
              <section className="summary">
                <div className="summary-score">
                  <span className="eyebrow">Highest score</span>
                  <span className="bignum">{scan.score.max.toFixed(1)}</span>
                  <ScoreBar score={scan.score.max} />
                </div>
                <div className="summary-facts">
                  <div>
                    <span className="eyebrow">Average</span>
                    <span className="fact">{scan.score.average.toFixed(1)}</span>
                    <span className="fact-note">mean across all {scan.findings.length} findings</span>
                  </div>
                  <div>
                    <span className="eyebrow">Findings</span>
                    <span className="fact">{scan.findings.length}</span>
                    <span className="fact-note">
                      {appFindings.length} in the app, {headerFindings.length} at the edge
                    </span>
                  </div>
                  <div>
                    <span className="eyebrow">Checks</span>
                    <span className="fact">{scan.checks.length}</span>
                    <span className="fact-note">
                      {scan.checks.filter((check) => check.status === 'pass').length} passed ·{' '}
                      {scan.checks.filter((check) => check.status === 'error').length} errored
                    </span>
                  </div>
                  <div>
                    <span className="eyebrow">Run</span>
                    <span className="fact">{scan.durationMs} ms</span>
                    <span className="fact-note">
                      scan {scan.id} · {scan.pages.length} pages, {scan.scripts.length} scripts
                    </span>
                  </div>
                </div>
                <div className="summary-mix">
                  <span className="eyebrow">Mix</span>
                  {(['critical', 'high', 'medium', 'low'] as const).map((severity) => (
                    <div key={severity} className="mix-row">
                      <SeverityTag severity={severity} />
                      <span className="mix-count">{scan.score.bySeverity[severity]}</span>
                    </div>
                  ))}
                </div>
              </section>

              <Coverage scan={scan} />

              <section className="panel">
                <div className="panel-head">
                  <h2>Findings</h2>
                  <span className="panel-meta">ordered by CVSS base score</span>
                </div>
                <p className="panel-note">
                  Split in two on purpose. The first group is the demo application's own code. The second is the hosting
                  edge that serves it, which the application cannot fix by editing a file.
                </p>
                <h3 className="group-title">
                  In the application <span className="group-count">{appFindings.length}</span>
                </h3>
                <ol className="findings">
                  {appFindings.map((finding) => {
                    const index = findings.indexOf(finding);
                    const key = `${finding.ruleId}-${index}`;
                    return (
                      <FindingCard
                        key={key}
                        finding={finding}
                        index={index}
                        open={expanded === key}
                        onToggle={() => setOpenId(expanded === key ? '' : key)}
                      />
                    );
                  })}
                </ol>

                <h3 className="group-title">
                  At the hosting edge <span className="group-count">{headerFindings.length}</span>
                </h3>
                <p className="group-note">
                  Response headers come from whatever serves the page. On a static host you cannot set them from the
                  repository, which is exactly why they are worth reporting separately instead of padding the app's
                  count.
                </p>
                <ol className="findings">
                  {headerFindings.map((finding) => {
                    const index = findings.indexOf(finding);
                    const key = `${finding.ruleId}-${index}`;
                    return (
                      <FindingCard
                        key={key}
                        finding={finding}
                        index={index}
                        open={expanded === key}
                        onToggle={() => setOpenId(expanded === key ? '' : key)}
                      />
                    );
                  })}
                </ol>
              </section>

              <section className="panel">
                <div className="panel-head">
                  <h2>Every check</h2>
                  <span className="panel-meta">including the ones that passed</span>
                </div>
                <p className="panel-note">
                  A scanner that only lists hits is asking you to trust its silence. These are the checks that ran and
                  found nothing on this target.
                </p>
                <CheckTable checks={scan.checks} />
              </section>
            </>
          ) : (
            <section className="panel empty">
              <h2>Nothing assessed yet</h2>
              <p>
                Press <strong>Run assessment</strong> and the engine will fetch the three demo pages, read the response
                headers, pull the scripts it ships, probe for build artefacts and run {ALL_RULES.length} checks against
                what came back.
              </p>
              <p className="panel-note">The rules that will run, in order:</p>
              <ul className="rule-catalogue">
                {ALL_RULES.map((rule) => (
                  <li key={rule.id}>
                    <span className="mono">{rule.id}</span>
                    <span>{rule.title}</span>
                    <span className="mono muted">{rule.owasp.id}</span>
                  </li>
                ))}
              </ul>
            </section>
          )}
        </div>

        <aside className="col-side">
          <ScopeCard scan={scan} />
          <TransportCard />
          <LogCard log={log} running={running} />
        </aside>
      </div>
    </div>
  );
}
