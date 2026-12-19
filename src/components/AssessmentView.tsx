import { useMemo, useState } from 'react';
import type { ProgressEvent, ScanResult } from '../engine';
import { ALL_RULES, CONTENT_RULES, HEADER_RULES } from '../engine';
import groundTruth from '../data/demo-ground-truth.json';
import tls from '../data/tls-observation.json';
import Findings from './findings';
import { CheckTable, Section } from './ui';
import type { Dir } from '../directions';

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
          <li key={entry}>{entry}</li>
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
      <h2 className="side-title">Transport · probed server-side</h2>
      <p className="side-note">
        A browser cannot report the negotiated protocol, cipher or certificate. This came from a real handshake made by{' '}
        <span className="mono">research/tls-probe.py</span>, captured <span className="mono">{tls.observed_at.slice(0, 10)}</span>.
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
    <section className="sec">
      <header className="sec-head">
        <h2>Coverage against the planted list</h2>
        <span className="sec-meta">
          {covered.length}/{planted.length} planted weaknesses found
        </span>
      </header>
      <p className="sec-note">
        Before the rules existed, every weakness in the demo target was written down in{' '}
        <span className="mono">src/data/demo-ground-truth.json</span>. This compares the run against that list, so a
        finding outside it is visible instead of being buried in the count.
      </p>
      <div className="cov">
        <div className="cov-cell">
          <span className="cov-k">Found</span>
          <span className="cov-big">
            {covered.length}
            <span>/{planted.length}</span>
          </span>
          <ul className="cov-list ok">
            {covered.map((ruleId) => (
              <li key={ruleId}>{ruleId}</li>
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
    </section>
  );
}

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
  const [openId, setOpenId] = useState<string | null>(null);
  const findings = scan?.findings ?? [];
  const headerFindings = findings.filter((finding) => finding.ruleId.startsWith('VS-HDR'));
  const appFindings = findings.filter((finding) => !finding.ruleId.startsWith('VS-HDR'));
  const firstApp = appFindings[0] ?? findings[0];
  const expanded = openId ?? (firstApp ? `${firstApp.ruleId}-${findings.indexOf(firstApp)}` : null);

  return (
    <div className="layout">
      <div className="col-main">
        {error ? (
          <section className="sec sec-error">
            <header className="sec-head">
              <h2>Run failed</h2>
              <span className="sec-meta">nothing was assessed</span>
            </header>
            <div className="sec-body">
              <p className="error-msg">{error}</p>
              <p className="sec-note-inline">
                The demo target is served from the same path as this page. If the path is wrong, every request 404s and
                there is nothing to assess. Check the browser network panel for the failing request before changing a
                rule.
              </p>
              <button type="button" className="btn" onClick={onRun}>
                Try again
              </button>
            </div>
          </section>
        ) : null}

        {scan ? (
          <>
            <Coverage scan={scan} />

            <Section
              title="Findings"
              meta={`${findings.length} findings · ordered by CVSS base score`}
              note="Split in two on purpose. The first group is the demo application's own code. The second is the hosting edge that serves it, which the application cannot fix by editing a file."
              flush
            >
              <Findings
                dir={dir}
                findings={findings}
                expanded={expanded}
                onToggle={(key) => setOpenId(expanded === key ? '' : key)}
              />
            </Section>

            <Section
              title="Every check"
              meta={`${scan.checks.length} checks · ${scan.checks.filter((c) => c.status === 'pass').length} passed · ${
                scan.checks.filter((c) => c.status === 'error').length
              } errored`}
              note="A scanner that only lists hits is asking you to trust its silence. These are the checks that ran and found nothing on this target."
              flush
            >
              <CheckTable checks={scan.checks} />
            </Section>
          </>
        ) : (
          <Section
            title="No run yet"
            meta={`${ALL_RULES.length} rules queued`}
            note={`The engine fetches the three demo pages, reads the response headers, pulls the scripts it ships, probes for build artefacts and runs ${ALL_RULES.length} checks against what came back.`}
            flush
          >
            <ul className="catalogue">
              {ALL_RULES.map((rule) => (
                <li key={rule.id}>
                  <span className="mono">{rule.id}</span>
                  <span>{rule.title}</span>
                  <span className="mono muted">{rule.owasp.id}</span>
                </li>
              ))}
            </ul>
          </Section>
        )}
      </div>

      <aside className="col-side">
        <ScopeCard scan={scan} />
        <TransportCard />
        <LogCard log={log} running={running} />
        <section className="side-card">
          <h2 className="side-title">Rules</h2>
          <ul className="kv">
            <li>
              <span>On the response</span>
              <span>{HEADER_RULES.length}</span>
            </li>
            <li>
              <span>On the source</span>
              <span>{CONTENT_RULES.length}</span>
            </li>
            <li>
              <span>Scoring</span>
              <span>CVSS 3.1 base</span>
            </li>
          </ul>
          <p className="side-note small">Nothing leaves your browser. Every request goes to this site.</p>
        </section>
      </aside>
    </div>
  );
}
