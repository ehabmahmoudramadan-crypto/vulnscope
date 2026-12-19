import { jsPDF } from 'jspdf';
import type { ScanResult, Severity } from '../engine';

const M = 16;
const PAGE_W = 210;
const PAGE_H = 297;

type RGB = [number, number, number];

const INK: RGB = [21, 26, 33];
const DIM: RGB = [92, 102, 117];
const RULE: RGB = [226, 231, 237];
const WASH: RGB = [245, 247, 250];

const SEV: Record<Severity, RGB> = {
  critical: [194, 24, 43],
  high: [180, 82, 10],
  medium: [138, 97, 0],
  low: [29, 78, 216],
};

const SEV_ORDER: Severity[] = ['critical', 'high', 'medium', 'low'];

export function buildReportPdf(scan: ScanResult): jsPDF {
  const doc = new jsPDF({ unit: 'mm', format: 'a4' });
  const width = PAGE_W - M * 2;
  const bottom = PAGE_H - 20;
  let y = M;

  const ink = (color: RGB) => doc.setTextColor(color[0], color[1], color[2]);

  const brk = (needed: number) => {
    if (y + needed <= bottom) return;
    doc.addPage();
    y = M;
  };

  const rule = (gap: number) => {
    brk(6);
    doc.setDrawColor(RULE[0], RULE[1], RULE[2]);
    doc.setLineWidth(0.2);
    doc.line(M, y, PAGE_W - M, y);
    y += gap;
  };

  const para = (
    value: string,
    o: {
      size?: number;
      font?: 'helvetica' | 'courier';
      style?: 'normal' | 'bold';
      color?: RGB;
      gap?: number;
      x?: number;
      w?: number;
    } = {},
  ) => {
    const { size = 9.5, font = 'helvetica', style = 'normal', color = INK, gap = 2.2, x = M, w = width } = o;
    doc.setFont(font, style);
    doc.setFontSize(size);
    ink(color);
    const lines = doc.splitTextToSize(value, w) as string[];
    const lh = size * 0.42;
    for (const line of lines) {
      brk(lh + 1);
      doc.text(line, x, y);
      y += lh;
    }
    y += gap;
  };

  const section = (num: string, title: string) => {
    brk(16);
    y += 3;
    rule(4.2);
    doc.setFont('courier', 'normal');
    doc.setFontSize(7.6);
    ink(DIM);
    doc.text(num, M, y);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8);
    doc.setCharSpace(0.45);
    ink(INK);
    doc.text(title.toUpperCase(), M + 8, y);
    doc.setCharSpace(0);
    y += 5;
  };

  const label = (value: string) => {
    brk(6);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(6.6);
    doc.setCharSpace(0.4);
    ink(DIM);
    doc.text(value.toUpperCase(), M, y);
    doc.setCharSpace(0);
    y += 3.4;
  };

  const codeBlock = (value: string, severity: Severity) => {
    doc.setFont('courier', 'normal');
    doc.setFontSize(7.4);
    const lines = doc.splitTextToSize(value, width - 7) as string[];
    const lh = 3.2;
    const h = lines.length * lh + 3;
    brk(h + 3);
    doc.setFillColor(WASH[0], WASH[1], WASH[2]);
    doc.rect(M, y - 1.6, width, h, 'F');
    doc.setFillColor(SEV[severity][0], SEV[severity][1], SEV[severity][2]);
    doc.rect(M, y - 1.6, 0.9, h, 'F');
    ink(INK);
    let cursor = y + 2;
    for (const line of lines) {
      doc.text(line, M + 4, cursor);
      cursor += lh;
    }
    y = y - 1.6 + h + 2.6;
  };

  const sevSquare = (severity: Severity, x: number, baseline: number) => {
    doc.setFillColor(SEV[severity][0], SEV[severity][1], SEV[severity][2]);
    doc.rect(x, baseline - 2.1, 2.1, 2.1, 'F');
  };

  /* ---- masthead ---- */

  doc.setDrawColor(INK[0], INK[1], INK[2]);
  doc.setLineWidth(0.5);
  doc.line(M, y, PAGE_W - M, y);
  y += 5.4;

  doc.setFont('courier', 'bold');
  doc.setFontSize(8.6);
  doc.setCharSpace(1.1);
  ink(INK);
  doc.text('VULNSCOPE', M, y);
  doc.setCharSpace(0);
  doc.setFont('courier', 'normal');
  doc.setFontSize(7.4);
  ink(DIM);
  doc.text('web application assessment', M + 27, y);
  doc.text(
    new Date(scan.finishedAt).toISOString().slice(0, 16).replace('T', ' ') + ' UTC',
    PAGE_W - M,
    y,
    { align: 'right' },
  );

  y += 2.6;
  rule(9);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(19);
  ink(INK);
  doc.text('Assessment report', M, y);
  y += 6.5;

  para(scan.target, { size: 7.4, font: 'courier', color: DIM, gap: 1.4 });
  para(
    `Scan ${scan.id} · engine ${scan.engine.version} with ${scan.engine.rules} rules · ${scan.durationMs} ms · ${scan.pages.length} pages · ${scan.scripts.length} scripts`,
    { size: 7.4, font: 'courier', color: DIM, gap: 1 },
  );

  /* ---- 01 summary ---- */

  section('01', 'Summary');

  const cellW = width / 4;
  brk(18);
  const bandTop = y;
  SEV_ORDER.forEach((severity, index) => {
    const x = M + index * cellW;
    doc.setDrawColor(RULE[0], RULE[1], RULE[2]);
    doc.setLineWidth(0.2);
    doc.rect(x, bandTop, cellW, 13);
    doc.setFillColor(SEV[severity][0], SEV[severity][1], SEV[severity][2]);
    doc.rect(x, bandTop, cellW, 1, 'F');
    doc.setFont('courier', 'bold');
    doc.setFontSize(13);
    ink(SEV[severity]);
    doc.text(String(scan.score.bySeverity[severity]), x + 3, bandTop + 7.6);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(6.2);
    doc.setCharSpace(0.4);
    ink(DIM);
    doc.text(severity.toUpperCase(), x + 3, bandTop + 11);
    doc.setCharSpace(0);
  });
  y = bandTop + 17;

  para(
    `${scan.findings.length} findings across ${scan.pages.length} pages, highest CVSS 3.1 base score ${scan.score.max.toFixed(
      1,
    )} and a mean of ${scan.score.average.toFixed(1)}. OWASP categories touched: ${
      scan.score.owaspCovered.join(', ') || 'none'
    }.`,
  );
  para(
    "The mean is the arithmetic mean of every finding's base score. It sits next to the worst single score on purpose: an average alone hides the outlier, and a maximum alone hides the pile.",
    { color: DIM, size: 9 },
  );

  /* ---- 02 scope ---- */

  section('02', 'Scope and method');
  const passed = scan.checks.filter((check) => check.status === 'pass');
  para(
    `Covered: ${scan.pages.map((page) => page.path).join(', ')}, plus ${scan.scripts.length} script resources served from the same origin. Response headers were read from the live response; the source of each page and same-origin script was parsed in the browser. ${scan.checks.length} checks ran: ${passed.length} passed, ${scan.checks.filter((c) => c.status === 'fail').length} produced findings, ${scan.checks.filter((c) => c.status === 'error').length} errored.`,
  );
  para(
    'No request left the scope allowlist, and no third-party host was contacted. The target path is fixed in the build and every request is checked against it before it is sent.',
    { color: DIM, size: 9 },
  );

  /* ---- 03 findings ---- */

  section('03', 'Findings');
  scan.findings.forEach((finding, index) => {
    brk(46);
    const top = y;
    sevSquare(finding.severity, M + 0.4, top + 2.6);

    doc.setFont('courier', 'normal');
    doc.setFontSize(7.4);
    ink(DIM);
    doc.text(String(index + 1).padStart(2, '0'), M + 4, top + 2.8);

    doc.setFont('courier', 'bold');
    doc.setFontSize(10);
    ink(SEV[finding.severity]);
    doc.text(finding.score.toFixed(1), M + 10, top + 2.8);

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(6.4);
    doc.setCharSpace(0.4);
    ink(SEV[finding.severity]);
    doc.text(finding.severity.toUpperCase(), M + 21, top + 2.8);
    doc.setCharSpace(0);

    y = top + 6.4;
    para(finding.title, { size: 10.6, style: 'bold', x: M + 21, w: width - 21, gap: 1.2 });
    para(
      `${finding.ruleId} · ${finding.cwe} · OWASP ${finding.owasp.id} ${finding.owasp.name} · ${finding.location} · confidence ${finding.confidence}`,
      { size: 7, font: 'courier', color: DIM, x: M + 21, w: width - 21, gap: 2.4 },
    );

    label('Observed');
    codeBlock(finding.evidence, finding.severity);
    para(finding.detail, { x: M + 21, w: width - 21 });
    label('Fix');
    para(finding.remediation, { x: M + 21, w: width - 21 });
    para(`CVSS 3.1 ${finding.vector}`, { size: 7, font: 'courier', color: DIM, x: M + 21, w: width - 21, gap: 1 });
    rule(5);
  });

  /* ---- appendix A ---- */

  section('A', 'Response headers as served');
  const headers = scan.pages[0]?.headers ?? [];
  for (const header of headers) {
    brk(4.5);
    doc.setFont('courier', 'normal');
    doc.setFontSize(7.2);
    ink(INK);
    doc.text(`${header.name}:`, M, y);
    const value = header.value.length > 92 ? `${header.value.slice(0, 92)}...` : header.value;
    ink(DIM);
    doc.text(value, M + 42, y);
    y += 3.6;
  }
  y += 3;

  /* ---- appendix B ---- */

  section('B', 'Artefact probes');
  for (const probe of scan.resources) {
    brk(4.5);
    doc.setFont('courier', 'normal');
    doc.setFontSize(7.2);
    ink(INK);
    doc.text(probe.path, M, y);
    ink(DIM);
    doc.text(`${probe.status || 'error'} — ${probe.note}`, M + 42, y);
    y += 3.6;
  }
  y += 3;

  /* ---- appendix C ---- */

  section('C', 'Checks that passed');
  for (const check of passed) {
    brk(4);
    doc.setFont('courier', 'normal');
    doc.setFontSize(7.2);
    ink(DIM);
    doc.text(check.id, M, y);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8);
    ink(INK);
    doc.text(check.title, M + 24, y);
    y += 3.7;
  }

  /* ---- footers ---- */

  const pages = doc.getNumberOfPages();
  for (let page = 1; page <= pages; page += 1) {
    doc.setPage(page);
    doc.setDrawColor(RULE[0], RULE[1], RULE[2]);
    doc.setLineWidth(0.2);
    doc.line(M, PAGE_H - 14, PAGE_W - M, PAGE_H - 14);
    doc.setFont('courier', 'normal');
    doc.setFontSize(6.8);
    ink(DIM);
    doc.text('VulnScope · assessment of the bundled demo target', M, PAGE_H - 10);
    doc.text(`${page} / ${pages}`, PAGE_W - M, PAGE_H - 10, { align: 'right' });
  }

  return doc;
}

export function downloadPdf(scan: ScanResult) {
  buildReportPdf(scan).save(`vulnscope-${scan.id.toLowerCase()}.pdf`);
}

export function downloadJson(scan: ScanResult) {
  const blob = new Blob([JSON.stringify(scan, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `vulnscope-${scan.id.toLowerCase()}.json`;
  link.click();
  URL.revokeObjectURL(url);
}
