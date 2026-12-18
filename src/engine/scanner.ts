import type {
  Finding,
  CheckOutcome,
  HeaderRecord,
  PageProbe,
  ProgressEvent,
  ResourceProbe,
  RiskSummary,
  ScanResult,
  ScriptProbe,
  Severity,
} from './types';
import { runContentRules, runHeaderRules, RULE_COUNT, ENGINE_VERSION } from './rules';
import type { SourceUnit } from './rules';

/**
 * VulnScope assesses exactly one thing: the demo application that ships inside
 * this repository, served from the same origin as the workbench. The allowlist
 * below is checked before any request leaves the browser, so a target outside
 * /demo/ cannot be scanned even if the UI is tampered with.
 */
export const BASE = import.meta.env.BASE_URL;
export const TARGET_ROOT = `${BASE}demo/`;

const PAGES = ['index.html', 'login.html', 'legacy/report.html'];
const PROBE_PATHS = ['app.js.map', 'app.js.bak', 'legacy/report.html.old'];

export function targetUrl(path: string): string {
  return new URL(`${TARGET_ROOT}${path}`, window.location.origin).href;
}

export function inScope(url: string): boolean {
  try {
    return new URL(url).href.startsWith(new URL(TARGET_ROOT, window.location.origin).href);
  } catch {
    return false;
  }
}

export function allowlist(): string[] {
  return [`${TARGET_ROOT}index.html`, `${TARGET_ROOT}login.html`, `${TARGET_ROOT}legacy/report.html`];
}

type Emit = (event: ProgressEvent) => void;

function headerList(headers: Headers): HeaderRecord[] {
  const out: HeaderRecord[] = [];
  headers.forEach((value, name) => out.push({ name: name.toLowerCase(), value }));
  return out.sort((a, b) => a.name.localeCompare(b.name));
}

function headerMap(headers: HeaderRecord[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const header of headers) out[header.name] = header.value;
  return out;
}

async function fetchPage(path: string, emit: Emit): Promise<PageProbe> {
  const url = targetUrl(path);
  if (!inScope(url)) throw new Error(`Refused: ${url} is outside the assessment scope`);
  const started = performance.now();
  const response = await fetch(url, { cache: 'no-store', redirect: 'follow', credentials: 'omit' });
  const body = await response.text();
  const ms = Math.round(performance.now() - started);
  emit({
    at: ms,
    phase: 'fetch',
    level: response.ok ? 'info' : 'warn',
    message: `GET ${path} → ${response.status} · ${body.length.toLocaleString()} bytes · ${ms} ms`,
  });
  return {
    path,
    url,
    status: response.status,
    ok: response.ok,
    contentType: response.headers.get('content-type') || '',
    bytes: body.length,
    ms,
    headers: headerList(response.headers),
    html: body,
  };
}

function scriptTags(html: string): Array<{ src: string; integrity: boolean }> {
  const out: Array<{ src: string; integrity: boolean }> = [];
  const re = /<script\b([^>]*)>/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(html))) {
    const attrs = match[1];
    const src = attrs.match(/\bsrc\s*=\s*["']([^"']+)["']/i);
    if (!src) continue;
    out.push({ src: src[1], integrity: /\bintegrity\s*=/i.test(attrs) });
  }
  return out;
}

async function probeScripts(pages: PageProbe[], emit: Emit): Promise<ScriptProbe[]> {
  const seen = new Set<string>();
  const out: ScriptProbe[] = [];
  for (const page of pages) {
    for (const tag of scriptTags(page.html)) {
      const absolute = new URL(tag.src, page.url);
      if (seen.has(absolute.href)) continue;
      seen.add(absolute.href);
      const sameOrigin = absolute.origin === window.location.origin;
      const path = sameOrigin ? absolute.pathname : absolute.href;
      if (!sameOrigin) {
        emit({ at: 0, phase: 'fetch', level: 'info', message: `SKIP ${absolute.host}${absolute.pathname} — third-party origin, not fetched` });
        out.push({ url: absolute.href, path, sameOrigin: false, hasIntegrity: tag.integrity, status: 0, bytes: 0, source: null });
        continue;
      }
      if (!inScope(absolute.href)) continue;
      try {
        const response = await fetch(absolute.href, { cache: 'no-store', credentials: 'omit' });
        const source = await response.text();
        emit({
          at: 0,
          phase: 'fetch',
          level: 'info',
          message: `GET ${absolute.pathname.replace(BASE, '')} → ${response.status} · ${source.length.toLocaleString()} bytes`,
        });
        out.push({
          url: absolute.href,
          path: absolute.pathname.replace(BASE, ''),
          sameOrigin: true,
          hasIntegrity: tag.integrity,
          status: response.status,
          bytes: source.length,
          source,
        });
      } catch (error) {
        emit({
          at: 0,
          phase: 'fetch',
          level: 'warn',
          message: `GET ${absolute.pathname} failed: ${error instanceof Error ? error.message : 'unknown'}`,
        });
      }
    }
  }
  return out;
}

async function probeArtefacts(emit: Emit): Promise<{ probes: ResourceProbe[]; statuses: Record<string, number> }> {
  const probes: ResourceProbe[] = [];
  const statuses: Record<string, number> = {};
  for (const path of PROBE_PATHS) {
    const url = targetUrl(path);
    if (!inScope(url)) continue;
    try {
      const response = await fetch(url, { cache: 'no-store', credentials: 'omit' });
      statuses[`demo/${path}`] = response.status;
      probes.push({
        path: `demo/${path}`,
        status: response.status,
        note: response.status === 200 ? 'served — build artefact is public' : 'not served',
      });
      emit({
        at: 0,
        phase: 'fetch',
        level: response.status === 200 ? 'fail' : 'pass',
        message: `PROBE demo/${path} → ${response.status}`,
      });
    } catch {
      probes.push({ path: `demo/${path}`, status: 0, note: 'request failed' });
      emit({ at: 0, phase: 'fetch', level: 'warn', message: `PROBE demo/${path} → request failed` });
    }
  }
  return { probes, statuses };
}

function summarise(findings: Finding[]): RiskSummary {
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  const owasp = new Set<string>();
  let total = 0;
  for (const finding of findings) {
    bySeverity[finding.severity] += 1;
    total += finding.score;
    owasp.add(finding.owasp.id);
  }
  const max = findings.reduce((acc, f) => Math.max(acc, f.score), 0);
  // No invented risk index: the two honest summaries are the worst single score
  // and the mean across findings, both of which a reader can recompute by hand.
  return {
    max,
    average: findings.length === 0 ? 0 : Math.round((total / findings.length) * 10) / 10,
    bySeverity,
    owaspCovered: [...owasp].sort(),
  };
}

export async function runScan(emit: Emit = () => {}): Promise<ScanResult> {
  const startedAt = new Date();
  const t0 = performance.now();
  emit({ at: 0, phase: 'scope', level: 'info', message: `Scope locked to ${TARGET_ROOT}** — ${PAGES.length} pages, ${PROBE_PATHS.length} artefact probes` });

  const pages: PageProbe[] = [];
  for (const path of PAGES) {
    try {
      pages.push(await fetchPage(path, emit));
    } catch (error) {
      emit({
        at: Math.round(performance.now() - t0),
        phase: 'fetch',
        level: 'fail',
        message: `GET ${path} failed: ${error instanceof Error ? error.message : 'unknown error'}`,
      });
    }
  }
  if (pages.length === 0) throw new Error('The demo target did not answer. Nothing was assessed.');

  const scripts = await probeScripts(pages, emit);
  const { probes: resources, statuses } = await probeArtefacts(emit);

  const primary = pages[0];
  const headers = headerMap(primary.headers);

  const sources: SourceUnit[] = [
    ...pages.map((page) => ({ label: `demo/${page.path}`, text: page.html, kind: 'html' as const })),
    ...scripts
      .filter((script) => script.source)
      .map((script) => ({ label: script.path, text: script.source as string, kind: 'js' as const })),
  ];

  const headerRun = runHeaderRules({ pagePath: `demo/${primary.path}`, headers, sources, resourceStatus: statuses });
  const contentRun = runContentRules({ pagePath: `demo/${primary.path}`, headers, sources, resourceStatus: statuses });

  // Header drift: the same rule set re-run against every other page's response.
  const drift: CheckOutcome[] = [];
  for (const page of pages.slice(1)) {
    const pageHeaders = headerMap(page.headers);
    const diff = Object.keys(headers).filter((name) => (headers[name] || '') !== (pageHeaders[name] || ''));
    drift.push({
      id: 'VS-HDR-DRIFT',
      title: `Header consistency across demo/${page.path}`,
      status: diff.length === 0 ? 'pass' : 'fail',
      detail: diff.length === 0 ? 'identical to the primary page' : `differs on: ${diff.join(', ')}`,
      ms: 0,
    });
  }

  const findings = [...headerRun.findings, ...contentRun.findings].sort((a, b) => b.score - a.score);
  const checks = [...headerRun.checks, ...contentRun.checks, ...drift];
  const finishedAt = new Date();
  const durationMs = Math.round(performance.now() - t0);

  emit({
    at: durationMs,
    phase: 'score',
    level: 'info',
    message: `${checks.length} checks · ${findings.length} findings · ${sources.length} sources parsed · ${durationMs} ms`,
  });
  emit({ at: durationMs, phase: 'done', level: 'pass', message: 'Assessment complete.' });

  return {
    id: (crypto.randomUUID?.() || String(Date.now())).slice(0, 8).toUpperCase(),
    target: new URL(TARGET_ROOT, window.location.origin).href,
    origin: window.location.origin,
    startedAt: startedAt.toISOString(),
    finishedAt: finishedAt.toISOString(),
    durationMs,
    pages,
    scripts,
    resources,
    findings,
    checks,
    score: summarise(findings),
    engine: { rules: RULE_COUNT, version: ENGINE_VERSION },
    scope: {
      allowlist: allowlist(),
      refused: 0,
      note: 'Requests are refused client-side unless they resolve under the demo target path.',
    },
  };
}
