import type { Finding, CheckOutcome, Confidence } from './types';
import { scoreVector, severityOf } from './cvss';

export interface SourceUnit {
  label: string;
  text: string;
  kind: 'html' | 'js';
}

export interface RuleInput {
  pagePath: string;
  headers: Record<string, string>;
  sources: SourceUnit[];
  resourceStatus: Record<string, number>;
}

interface RuleHit {
  evidence: string;
  location: string;
}

interface Rule {
  id: string;
  title: string;
  vector: string;
  owasp: { id: string; name: string };
  cwe: string;
  detail: string;
  remediation: string;
  confidence: Confidence;
  replayable?: boolean;
  run(input: RuleInput): RuleHit[];
}

const OWASP = {
  a01: { id: 'A01:2021', name: 'Broken Access Control' },
  a02: { id: 'A02:2021', name: 'Cryptographic Failures' },
  a03: { id: 'A03:2021', name: 'Injection' },
  a05: { id: 'A05:2021', name: 'Security Misconfiguration' },
  a06: { id: 'A06:2021', name: 'Vulnerable and Outdated Components' },
  a07: { id: 'A07:2021', name: 'Identification and Authentication Failures' },
  a08: { id: 'A08:2021', name: 'Software and Data Integrity Failures' },
};

// Vectors are CVSS 3.1 base scores. They describe the class of weakness as it
// presents on this target, not a claim about a specific exploit chain.
const V = {
  hsts: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N',
  csp: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
  nosniff: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N',
  frame: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N',
  disclosure: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N',
  xss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
  mixed: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N',
  sri: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N',
  secret: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
  credsInUrl: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
  corsCreds: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
};

function lineOf(text: string, index: number): number {
  return text.slice(0, index).split('\n').length;
}

function snippet(text: string, index: number, len = 150): string {
  const start = Math.max(0, index - 24);
  return text
    .slice(start, index + len)
    .replace(/\s+/g, ' ')
    .trim();
}

function stripHtmlComments(html: string): string {
  return html.replace(/<!--[\s\S]*?-->/g, (m) => ' '.repeat(m.length));
}

const TAINT =
  /(location\s*\.\s*(?:hash|search|href)|document\s*\.\s*(?:URL|referrer)|window\s*\.\s*name|\bevent\s*\.\s*data\b|\be\s*\.\s*data\b|(?:local|session)Storage\s*\.\s*getItem|new\s+URLSearchParams|URLSearchParams\s*\()/;

function taintedVariables(sources: SourceUnit[]): Set<string> {
  const assignments: Array<{ name: string; rhs: string }> = [];
  for (const source of sources) {
    const re = /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]{0,220})/g;
    let match: RegExpExecArray | null;
    while ((match = re.exec(source.text))) assignments.push({ name: match[1], rhs: match[2] });
  }
  const vars = new Set<string>();
  for (const assignment of assignments) if (TAINT.test(assignment.rhs)) vars.add(assignment.name);
  // Chained assignment (const raw = location.search; const term = params.get(...))
  // is followed to a fixed point, three passes deep at most.
  for (let pass = 0; pass < 3; pass += 1) {
    let grew = false;
    for (const assignment of assignments) {
      if (vars.has(assignment.name)) continue;
      for (const name of vars) {
        if (new RegExp(`(^|[^\\w$.])${name.replace(/\$/g, '\\$')}([^\\w$]|$)`).test(assignment.rhs)) {
          vars.add(assignment.name);
          grew = true;
          break;
        }
      }
    }
    if (!grew) break;
  }
  return vars;
}

function isTainted(expr: string, vars: Set<string>): boolean {
  if (TAINT.test(expr)) return true;
  for (const name of vars) {
    if (new RegExp(`(^|[^\\w$.])${name.replace(/\$/g, '\\$')}([^\\w$]|$)`).test(expr)) return true;
  }
  return false;
}

function isSanitized(expr: string): boolean {
  return /(DOMPurify|sanitizeHtml|escapeHtml|textContent|createTextNode)/.test(expr);
}

function statementAfter(text: string, index: number, cap = 260): string {
  const rest = text.slice(index, index + cap);
  const stop = rest.search(/[;\n]/);
  return stop === -1 ? rest : rest.slice(0, stop);
}

function eachSource(input: RuleInput, fn: (source: SourceUnit) => RuleHit[]): RuleHit[] {
  const hits: RuleHit[] = [];
  for (const source of input.sources) hits.push(...fn(source));
  return hits;
}

const ADVISORIES: Array<{
  name: RegExp;
  minimum: [number, number, number];
  advisory: string;
}> = [
  { name: /jquery[-./_]?(\d+)\.(\d+)\.(\d+)/i, minimum: [3, 5, 0], advisory: 'CVE-2020-11022 / CVE-2020-11023 (XSS in htmlPrefilter)' },
  { name: /bootstrap[-./_]?(\d+)\.(\d+)\.(\d+)/i, minimum: [3, 4, 1], advisory: 'CVE-2019-8331 (XSS in tooltip and popover data attributes)' },
  { name: /lodash[-./_]?(\d+)\.(\d+)\.(\d+)/i, minimum: [4, 17, 21], advisory: 'CVE-2021-23337 (command injection in template)' },
  { name: /moment[-./_]?(\d+)\.(\d+)\.(\d+)/i, minimum: [2, 29, 4], advisory: 'CVE-2022-31129 (ReDoS in RFC2822 parsing)' },
  { name: /angular(?:\.min)?[-./_]?(\d+)\.(\d+)\.(\d+)/i, minimum: [1, 8, 0], advisory: 'AngularJS is end of life; CVE-2020-7676 and later fixes only landed in 1.8.x' },
];

const SECRET_PATTERNS: Array<{ re: RegExp; label: string }> = [
  { re: /AKIA[0-9A-Z]{16}/, label: 'AWS access key id' },
  { re: /sk_live_[0-9a-zA-Z]{16,}/, label: 'live payment API key' },
  { re: /ghp_[0-9A-Za-z]{30,}/, label: 'GitHub personal access token' },
  { re: /(?:api[_-]?key|apikey|secret|client[_-]?secret|access[_-]?token|password|passwd)\s*[:=]\s*["'][^"'\s]{8,}["']/i, label: 'hardcoded credential' },
];

const PLACEHOLDER = /(YOUR_|your-|xxxx|<[^>]+>|example|placeholder|changeme|process\.env|import\.meta\.env|\$\{)/i;

export const HEADER_RULES: Rule[] = [
  {
    id: 'VS-HDR-01',
    title: 'Strict-Transport-Security is not set',
    vector: V.hsts,
    owasp: OWASP.a05,
    cwe: 'CWE-319',
    detail:
      'The response carries no HSTS header, so a browser has no instruction to keep using HTTPS for this host. One plain-HTTP request (a typed URL, an old bookmark, a link from an email) is enough to be downgraded before the redirect lands.',
    remediation:
      'Send Strict-Transport-Security: max-age=31536000; includeSubDomains on every HTTPS response. Start with a short max-age while you confirm no plain-HTTP dependency exists.',
    confidence: 'high',
    run: (input) => {
      const value = input.headers['strict-transport-security'];
      if (value) return [];
      return [{ evidence: 'No strict-transport-security header in the response.', location: input.pagePath }];
    },
  },
  {
    id: 'VS-HDR-02',
    title: 'No Content-Security-Policy',
    vector: V.csp,
    owasp: OWASP.a05,
    cwe: 'CWE-1021',
    detail:
      'Without a CSP the browser will execute any script that reaches the page, including one injected through a DOM sink. A policy is the one control that still limits damage after an injection succeeds.',
    remediation:
      'Serve a policy that starts in report-only mode, then enforce: default-src \'self\'; script-src \'self\'; object-src \'none\'; base-uri \'none\'; frame-ancestors \'none\'.',
    confidence: 'high',
    run: (input) => {
      if (input.headers['content-security-policy']) return [];
      return [{ evidence: 'No content-security-policy header in the response.', location: input.pagePath }];
    },
  },
  {
    id: 'VS-HDR-03',
    title: 'MIME sniffing is not blocked',
    vector: V.nosniff,
    owasp: OWASP.a05,
    cwe: 'CWE-693',
    detail:
      'X-Content-Type-Options is missing, so a browser may reinterpret a response as a different type than the server declared. An uploaded text file can become a script.',
    remediation: 'Send X-Content-Type-Options: nosniff on every response.',
    confidence: 'high',
    run: (input) => {
      const value = (input.headers['x-content-type-options'] || '').toLowerCase();
      if (value.includes('nosniff')) return [];
      return [{ evidence: value ? `x-content-type-options: ${value}` : 'No x-content-type-options header.', location: input.pagePath }];
    },
  },
  {
    id: 'VS-HDR-04',
    title: 'Page can be framed by any origin',
    vector: V.frame,
    owasp: OWASP.a05,
    cwe: 'CWE-1021',
    detail:
      'Neither X-Frame-Options nor a CSP frame-ancestors directive is present, so the page can be embedded in an attacker page and used to clickjack actions the user believes they are taking elsewhere.',
    remediation: 'Send frame-ancestors \'none\' in the CSP, or X-Frame-Options: DENY where the CSP cannot be set.',
    confidence: 'high',
    run: (input) => {
      const csp = (input.headers['content-security-policy'] || '').toLowerCase();
      if (input.headers['x-frame-options'] || csp.includes('frame-ancestors')) return [];
      return [{ evidence: 'No x-frame-options header and no frame-ancestors directive.', location: input.pagePath }];
    },
  },
  {
    id: 'VS-HDR-05',
    title: 'No Referrer-Policy',
    vector: V.disclosure,
    owasp: OWASP.a05,
    cwe: 'CWE-200',
    detail:
      'Without a referrer policy the full URL of this page travels to every third party it loads or links to, including any token or identifier that ends up in a query string.',
    remediation: 'Send Referrer-Policy: strict-origin-when-cross-origin, or no-referrer where nothing depends on the referrer.',
    confidence: 'high',
    run: (input) => (input.headers['referrer-policy'] ? [] : [{ evidence: 'No referrer-policy header.', location: input.pagePath }]),
  },
  {
    id: 'VS-HDR-06',
    title: 'No Permissions-Policy',
    vector: V.disclosure,
    owasp: OWASP.a05,
    cwe: 'CWE-693',
    detail:
      'Browser features (camera, microphone, geolocation, clipboard) are available to any script on the page because the response does not narrow them.',
    remediation: 'Send Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=().',
    confidence: 'high',
    run: (input) => (input.headers['permissions-policy'] ? [] : [{ evidence: 'No permissions-policy header.', location: input.pagePath }]),
  },
  {
    id: 'VS-HDR-07',
    title: 'Response headers disclose the hosting stack',
    vector: V.disclosure,
    owasp: OWASP.a05,
    cwe: 'CWE-200',
    detail:
      'The server header names the platform and edge cache serving the page. It is a small hint, not a vulnerability on its own, but it is free information for whoever is choosing what to try next.',
    remediation: 'Strip or generalise identifying headers at the edge (server, x-powered-by, x-served-by).',
    confidence: 'high',
    run: (input) => {
      const server = input.headers['server'];
      if (!server) return [];
      return [{ evidence: `server: ${server}`, location: input.pagePath }];
    },
  },
  {
    id: 'VS-HDR-08',
    title: 'Cross-origin reads are open to every site',
    vector: V.disclosure,
    owasp: OWASP.a05,
    cwe: 'CWE-942',
    detail:
      'Access-Control-Allow-Origin is a wildcard, so any page on the web can read this response with fetch(). Harmless for a public static asset, a data leak for anything else that inherits the header.',
    remediation: 'Replace the wildcard with an explicit allowlist of origins, and never combine a wildcard with credentials.',
    confidence: 'high',
    run: (input) => {
      const origin = input.headers['access-control-allow-origin'];
      if (!origin || origin.trim() !== '*') return [];
      const credentials = (input.headers['access-control-allow-credentials'] || '').toLowerCase();
      const evidence = `access-control-allow-origin: ${origin}${credentials ? `; access-control-allow-credentials: ${credentials}` : ''}`;
      return [{ evidence, location: input.pagePath }];
    },
  },
];

export const CONTENT_RULES: Rule[] = [
  {
    id: 'VS-DOM-01',
    title: 'DOM sink receives attacker-controlled input',
    vector: V.xss,
    owasp: OWASP.a03,
    cwe: 'CWE-79',
    detail:
      'A value that comes from the URL (hash, query string, referrer) or from a message is written into innerHTML/outerHTML. The browser parses it as markup, so an image tag with a broken source becomes script execution in this origin.',
    remediation:
      'Assign through textContent, or build nodes with createElement. If markup is genuinely required, parse it and run it through a maintained sanitiser (DOMPurify) with an explicit allowlist.',
    confidence: 'high',
    replayable: true,
    run: (input) => {
      const vars = taintedVariables(input.sources);
      return eachSource(input, (source) => {
        const hits: RuleHit[] = [];
        const re = /\.\s*(?:innerHTML|outerHTML)\s*\+?=/g;
        let match: RegExpExecArray | null;
        while ((match = re.exec(source.text))) {
          const stmt = statementAfter(source.text, match.index);
          const eq = stmt.indexOf('=');
          const rhs = eq === -1 ? '' : stmt.slice(eq + 1);
          if (isSanitized(rhs) || !isTainted(rhs, vars)) continue;
          hits.push({
            evidence: snippet(source.text, match.index),
            location: `${source.label}:${lineOf(source.text, match.index)}`,
          });
        }
        return hits;
      });
    },
  },
  {
    id: 'VS-DOM-02',
    title: 'document.write receives attacker-controlled input',
    vector: V.xss,
    owasp: OWASP.a03,
    cwe: 'CWE-79',
    detail:
      'document.write and insertAdjacentHTML parse their argument as markup. Fed from the URL, they are a direct cross-site scripting sink and they also break the parser state of the page.',
    remediation: 'Replace the call with DOM construction (createElement / appendChild) or textContent.',
    confidence: 'high',
    replayable: true,
    run: (input) => {
      const vars = taintedVariables(input.sources);
      return eachSource(input, (source) => {
        const hits: RuleHit[] = [];
        const re = /(document\s*\.\s*write(?:ln)?|insertAdjacentHTML)\s*\(/g;
        let match: RegExpExecArray | null;
        while ((match = re.exec(source.text))) {
          const raw = source.text.slice(match.index + match[0].length, match.index + match[0].length + 240);
          const close = raw.indexOf(')');
          const call = close === -1 ? raw : raw.slice(0, close);
          // insertAdjacentHTML(position, markup) — the markup is the second argument.
          const expr = match[1] === 'insertAdjacentHTML' ? call.slice(call.indexOf(',') + 1) : call;
          if (isSanitized(expr) || !isTainted(expr, vars)) continue;
          hits.push({
            evidence: snippet(source.text, match.index),
            location: `${source.label}:${lineOf(source.text, match.index)}`,
          });
        }
        return hits;
      });
    },
  },
  {
    id: 'VS-JS-03',
    title: 'eval or Function constructor runs a runtime string',
    vector: V.xss,
    owasp: OWASP.a03,
    cwe: 'CWE-95',
    detail:
      'A string assembled at runtime is evaluated as code. Any input that reaches that string becomes code execution with the page\'s privileges.',
    remediation: 'Replace with explicit parsing (JSON.parse) or a lookup table of allowed operations.',
    confidence: 'medium',
    run: (input) =>
      eachSource(input, (source) => {
        if (source.kind !== 'js' && !/<script/i.test(source.text)) return [];
        const hits: RuleHit[] = [];
        const re = /(?:\beval\s*\(|new\s+Function\s*\()/g;
        let match: RegExpExecArray | null;
        while ((match = re.exec(source.text))) {
          const arg = source.text.slice(match.index + match[0].length, match.index + match[0].length + 200);
          const close = arg.indexOf(')');
          const expr = (close === -1 ? arg : arg.slice(0, close)).trim();
          if (/^["'][^"']*["']$/.test(expr)) continue;
          hits.push({
            evidence: snippet(source.text, match.index),
            location: `${source.label}:${lineOf(source.text, match.index)}`,
          });
        }
        return hits;
      }),
  },
  {
    id: 'VS-MIX-04',
    title: 'Subresource is loaded over plain HTTP',
    vector: V.mixed,
    owasp: OWASP.a05,
    cwe: 'CWE-311',
    detail:
      'A resource URL uses http:// on an https page. Modern browsers block the request outright, and anything they do not block travels unencrypted and can be replaced in transit.',
    remediation: 'Use https:// for every subresource, and add upgrade-insecure-requests to the CSP while the last references are cleaned up.',
    confidence: 'high',
    run: (input) =>
      eachSource(input, (source) => {
        if (source.kind !== 'html') return [];
        const text = stripHtmlComments(source.text);
        const hits: RuleHit[] = [];
        const re = /(?:src|href|action|poster)\s*=\s*["'](http:\/\/[^"']+)["']/gi;
        let match: RegExpExecArray | null;
        while ((match = re.exec(text)) && hits.length < 3) {
          hits.push({
            evidence: snippet(text, match.index),
            location: `${source.label}:${lineOf(text, match.index)}`,
          });
        }
        return hits;
      }),
  },
  {
    id: 'VS-SRI-05',
    title: 'Third-party script is loaded without an integrity hash',
    vector: V.sri,
    owasp: OWASP.a08,
    cwe: 'CWE-353',
    detail:
      'A script or stylesheet comes from another origin with no integrity attribute, so whoever controls that origin controls code running on this page. A CDN compromise or a changed file is silently accepted.',
    remediation: 'Add integrity="sha384-…" and crossorigin="anonymous" to every external script and stylesheet, and pin the exact version.',
    confidence: 'high',
    run: (input) =>
      eachSource(input, (source) => {
        if (source.kind !== 'html') return [];
        const text = stripHtmlComments(source.text);
        const hits: RuleHit[] = [];
        const re = /<(script|link)\b[^>]*>/gi;
        let match: RegExpExecArray | null;
        while ((match = re.exec(text))) {
          const tag = match[0];
          const isScript = match[1].toLowerCase() === 'script';
          const srcMatch = tag.match(isScript ? /\bsrc\s*=\s*["']([^"']+)["']/i : /\bhref\s*=\s*["']([^"']+)["']/i);
          if (!srcMatch) continue;
          if (!/^https?:\/\//i.test(srcMatch[1])) continue;
          if (isScript && /type\s*=\s*["']application\/(ld\+)?json["']/i.test(tag)) continue;
          if (/\bintegrity\s*=/i.test(tag)) continue;
          hits.push({
            evidence: snippet(text, match.index, 180),
            location: `${source.label}:${lineOf(text, match.index)}`,
          });
        }
        return hits;
      }),
  },
  {
    id: 'VS-LIB-06',
    title: 'Pinned library version sits below a published fix',
    vector: V.mixed,
    owasp: OWASP.a06,
    cwe: 'CWE-1104',
    detail:
      'The version string in the script URL matches a library release that predates a published security fix. The match is on the URL, not on the file contents, so treat it as a lead to confirm rather than a proof.',
    remediation: 'Move to the first fixed release, keep the version pinned, and add an integrity hash.',
    confidence: 'medium',
    run: (input) =>
      eachSource(input, (source) => {
        if (source.kind !== 'html') return [];
        const text = stripHtmlComments(source.text);
        const hits: RuleHit[] = [];
        for (const advisory of ADVISORIES) {
          const re = /<(?:script|link)\b[^>]*(?:src|href)\s*=\s*["']([^"']+)["'][^>]*>/gi;
          let match: RegExpExecArray | null;
          while ((match = re.exec(text))) {
            const version = match[1].match(advisory.name);
            if (!version) continue;
            const found: [number, number, number] = [Number(version[1]), Number(version[2]), Number(version[3])];
            const below =
              found[0] < advisory.minimum[0] ||
              (found[0] === advisory.minimum[0] && found[1] < advisory.minimum[1]) ||
              (found[0] === advisory.minimum[0] && found[1] === advisory.minimum[1] && found[2] < advisory.minimum[2]);
            if (!below) continue;
            hits.push({
              evidence: `${match[1]} — ${found.join('.')} is below ${advisory.minimum.join('.')} (${advisory.advisory})`,
              location: `${source.label}:${lineOf(text, match.index)}`,
            });
          }
        }
        return hits;
      }),
  },
  {
    id: 'VS-SEC-07',
    title: 'Credential material is embedded in shipped source',
    vector: V.secret,
    owasp: OWASP.a02,
    cwe: 'CWE-798',
    detail:
      'A key-shaped literal is part of a file every visitor downloads. Anything shipped to the browser is public the moment it is published, regardless of how the variable is named.',
    remediation: 'Revoke the value, then move the call to a server endpoint that holds the secret. Never ship a live key in client code.',
    confidence: 'high',
    run: (input) =>
      eachSource(input, (source) => {
        const hits: RuleHit[] = [];
        for (const pattern of SECRET_PATTERNS) {
          const re = new RegExp(pattern.re.source, pattern.re.flags.includes('g') ? pattern.re.flags : pattern.re.flags + 'g');
          let match: RegExpExecArray | null;
          while ((match = re.exec(source.text))) {
            if (PLACEHOLDER.test(match[0])) continue;
            hits.push({
              evidence: `${pattern.label}: ${match[0].slice(0, 96)}`,
              location: `${source.label}:${lineOf(source.text, match.index)}`,
            });
          }
        }
        return hits.slice(0, 3);
      }),
  },
  {
    id: 'VS-CMT-08',
    title: 'Comment leaks internal detail',
    vector: V.disclosure,
    owasp: OWASP.a05,
    cwe: 'CWE-615',
    detail:
      'A comment in shipped source names an internal host, a credential or a known-broken path. Comments are delivered to every visitor; they are notes to the next reader, including the wrong one.',
    remediation: 'Strip comments from production builds and move operational notes into the repository only.',
    confidence: 'medium',
    run: (input) =>
      eachSource(input, (source) => {
        const hits: RuleHit[] = [];
        const commentRe = source.kind === 'html' ? /<!--([\s\S]*?)-->/g : /\/\/([^\n]*)|(?:\/\*([\s\S]*?)\*\/)/g;
        const interesting = /(password|passwd|pwd|credential|secret|api[_-]?key|\b10\.\d+\.\d+\.\d+\b|\b192\.168\.\d+\.\d+\b|\.internal\b|\.local\b|TODO|FIXME|admin)/i;
        let match: RegExpExecArray | null;
        while ((match = commentRe.exec(source.text)) && hits.length < 3) {
          const body = match[1] ?? match[2] ?? '';
          if (!interesting.test(body)) continue;
          hits.push({
            evidence: snippet(source.text, match.index, 140),
            location: `${source.label}:${lineOf(source.text, match.index)}`,
          });
        }
        return hits;
      }),
  },
  {
    id: 'VS-FRM-09',
    title: 'Password field is submitted in the URL',
    vector: V.credsInUrl,
    owasp: OWASP.a07,
    cwe: 'CWE-598',
    detail:
      'The form has no method, or method="get", so the password becomes a query parameter. It then lives in the address bar, the browser history, the referrer header and every proxy log on the way.',
    remediation: 'Use method="post" with an https action, and never put a secret in a query string.',
    confidence: 'high',
    run: (input) =>
      eachSource(input, (source) => {
        if (source.kind !== 'html') return [];
        const hits: RuleHit[] = [];
        const re = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
        let match: RegExpExecArray | null;
        while ((match = re.exec(source.text))) {
          if (!/type\s*=\s*["']?password/i.test(match[2])) continue;
          const method = match[1].match(/method\s*=\s*["']?([a-z]+)/i);
          if (method && method[1].toLowerCase() !== 'get') continue;
          hits.push({
            evidence: snippet(source.text, match.index, 200),
            location: `${source.label}:${lineOf(source.text, match.index)}`,
          });
        }
        return hits;
      }),
  },
  {
    id: 'VS-FRM-10',
    title: 'Password field asks the browser to remember it',
    vector: V.sri,
    owasp: OWASP.a07,
    cwe: 'CWE-522',
    detail:
      'The password input carries no autocomplete hint, so shared machines and browser sync will store the credential for whoever uses the profile next.',
    remediation: 'Add autocomplete="current-password" on sign-in forms and autocomplete="new-password" on registration forms.',
    confidence: 'low',
    run: (input) =>
      eachSource(input, (source) => {
        if (source.kind !== 'html') return [];
        const hits: RuleHit[] = [];
        const re = /<input\b[^>]*>/gi;
        let match: RegExpExecArray | null;
        while ((match = re.exec(source.text))) {
          const tag = match[0];
          if (!/type\s*=\s*["']?password/i.test(tag)) continue;
          if (/autocomplete\s*=\s*["']?(off|new-password|current-password)/i.test(tag)) continue;
          hits.push({
            evidence: snippet(source.text, match.index, 140),
            location: `${source.label}:${lineOf(source.text, match.index)}`,
          });
        }
        return hits;
      }),
  },
  {
    id: 'VS-LNK-11',
    title: 'New tab can reach back into this page',
    vector: V.sri,
    owasp: OWASP.a05,
    cwe: 'CWE-1022',
    detail:
      'A link opens target="_blank" without rel="noopener". The opened page gets a handle on this window through window.opener and can navigate it elsewhere while the tab is behind the user.',
    remediation: 'Add rel="noopener noreferrer" to every target="_blank" link.',
    confidence: 'high',
    run: (input) =>
      eachSource(input, (source) => {
        if (source.kind !== 'html') return [];
        const hits: RuleHit[] = [];
        const re = /<a\b[^>]*>/gi;
        let match: RegExpExecArray | null;
        while ((match = re.exec(source.text))) {
          const tag = match[0];
          if (!/target\s*=\s*["']?_blank/i.test(tag)) continue;
          if (/rel\s*=\s*["'][^"']*noopener/i.test(tag)) continue;
          hits.push({
            evidence: snippet(source.text, match.index, 150),
            location: `${source.label}:${lineOf(source.text, match.index)}`,
          });
        }
        return hits;
      }),
  },
  {
    id: 'VS-BKP-12',
    title: 'Build artefact is served from the web root',
    vector: V.credsInUrl,
    owasp: OWASP.a05,
    cwe: 'CWE-538',
    detail:
      'A source map or backup file answered with a 200. Source maps reconstruct the original TypeScript, including comments and internal paths, for anyone who asks.',
    remediation: 'Exclude maps from the published build, or restrict them to an authenticated internal host.',
    confidence: 'high',
    run: (input) => {
      const hits: RuleHit[] = [];
      for (const [path, status] of Object.entries(input.resourceStatus)) {
        if (status !== 200) continue;
        hits.push({ evidence: `GET ${path} → 200`, location: path });
      }
      return hits;
    },
  },
];

export const ALL_RULES: Rule[] = [...HEADER_RULES, ...CONTENT_RULES];

function toFinding(rule: Rule, hit: RuleHit, pagePath: string): Finding {
  const score = scoreVector(rule.vector);
  return {
    ruleId: rule.id,
    title: rule.title,
    severity: severityOf(score),
    score,
    vector: rule.vector,
    owasp: rule.owasp,
    cwe: rule.cwe,
    confidence: rule.confidence,
    location: hit.location,
    evidence: hit.evidence,
    detail: rule.detail,
    remediation: rule.remediation,
    page: pagePath,
    replayable: Boolean(rule.replayable),
  };
}

export interface RuleRunResult {
  findings: Finding[];
  checks: CheckOutcome[];
}

function runRules(rules: Rule[], input: RuleInput, only?: string[]): RuleRunResult {
  const findings: Finding[] = [];
  const checks: CheckOutcome[] = [];
  for (const rule of rules) {
    if (only && !only.includes(rule.id)) continue;
    const started = performance.now();
    try {
      const hits = rule.run(input);
      const elapsed = Math.max(0, Math.round(performance.now() - started));
      if (hits.length === 0) {
        checks.push({ id: rule.id, title: rule.title, status: 'pass', detail: 'no match', ms: elapsed });
        continue;
      }
      for (const hit of hits.slice(0, 4)) findings.push(toFinding(rule, hit, input.pagePath));
      checks.push({
        id: rule.id,
        title: rule.title,
        status: 'fail',
        detail: `${hits.length} match${hits.length === 1 ? '' : 'es'}`,
        ms: elapsed,
      });
    } catch (error) {
      checks.push({
        id: rule.id,
        title: rule.title,
        status: 'error',
        detail: error instanceof Error ? error.message : 'rule threw',
        ms: 0,
      });
    }
  }
  return { findings, checks };
}

export function runHeaderRules(input: RuleInput): RuleRunResult {
  return runRules(HEADER_RULES, input);
}

export function runContentRules(input: RuleInput): RuleRunResult {
  return runRules(CONTENT_RULES, input);
}

export const RULE_COUNT = ALL_RULES.length;
export const ENGINE_VERSION = '1.0.0';
export { OWASP, V as VECTORS };
