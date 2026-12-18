import { jsPDF } from 'jspdf';
import type { ScanResult } from '../engine';

const M = 18;
const PAGE_W = 210;
const PAGE_H = 297;
const INK: [number, number, number] = [22, 22, 15];
const SOFT: [number, number, number] = [90, 90, 78];
const RULE: [number, number, number] = [206, 202, 188];
const ACCENT: [number, number, number] = [193, 68, 14];

export function buildReportPdf(scan: ScanResult): jsPDF {
  const doc = new jsPDF({ unit: 'mm', format: 'a4' });
  let y = M;
  const width = PAGE_W - M * 2;
  const bottom = PAGE_H - 24;

  const pageBreak = (needed: number) => {
    if (y + needed <= bottom) return;
    doc.addPage();
    y = M;
  };

  const text = (
    value: string,
    options: { size?: number; font?: 'helvetica' | 'times' | 'courier'; style?: string; color?: [number, number, number]; gap?: number; x?: number; maxWidth?: number } = {},
  ) => {
    const { size = 10, font = 'helvetica', style = 'normal', color = INK, gap = 2, x = M, maxWidth = width } = options;
    doc.setFont(font, style);
    doc.setFontSize(size);
    doc.setTextColor(color[0], color[1], color[2]);
    const lines = doc.splitTextToSize(value, maxWidth) as string[];
    for (const line of lines) {
      pageBreak(size * 0.5 + 2);
      doc.text(line, x, y);
      y += size * 0.42;
    }
    y += gap;
  };

  const hr = (gap = 3) => {
    pageBreak(6);
    doc.setDrawColor(RULE[0], RULE[1], RULE[2]);
    doc.setLineWidth(0.2);
    doc.line(M, y, PAGE_W - M, y);
    y += gap;
  };

  doc.setDrawColor(INK[0], INK[1], INK[2]);
  doc.setLineWidth(0.6);
  doc.line(M, y, PAGE_W - M, y);
  y += 6;
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(INK[0], INK[1], INK[2]);
  doc.text('VULNSCOPE', M, y);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8);
  doc.setTextColor(SOFT[0], SOFT[1], SOFT[2]);
  doc.text('Web application assessment', M + 32, y);
  doc.text(new Date(scan.finishedAt).toISOString().slice(0, 16).replace('T', ' ') + ' UTC', PAGE_W - M, y, { align: 'right' });
  y += 4;
  hr(6);

  text('Assessment report', { size: 22, font: 'times', style: 'bold', gap: 1 });
  text(scan.target, { size: 9, font: 'courier', color: SOFT, gap: 5 });

  text(
    `Scan ${scan.id} · ${scan.findings.length} findings · highest CVSS base score ${scan.score.max.toFixed(1)} · mean score ${scan.score.average.toFixed(1)} · ${scan.durationMs} ms · engine ${scan.engine.version} with ${scan.engine.rules} rules`,
    { size: 9, color: SOFT, gap: 5 },
  );

  text('Summary', { size: 13, font: 'times', style: 'bold', gap: 2 });
  const severity = scan.score.bySeverity;
  text(
    `Critical ${severity.critical} · High ${severity.high} · Medium ${severity.medium} · Low ${severity.low}. The mean score is the arithmetic mean of every finding's CVSS base score, shown next to the worst single score so that one outlier cannot stand in for the whole picture.`,
    { size: 9.5, gap: 4 },
  );

  text('Scope and method', { size: 13, font: 'times', style: 'bold', gap: 2 });
  text(
    `This assessment covered ${scan.pages.length} pages and ${scan.scripts.length} scripts served under ${scan.target}. Response headers were read from the live response; the source of each page and same-origin script was parsed in the browser. ${scan.checks.length} checks ran: ${scan.checks.filter((c) => c.status === 'pass').length} passed, ${scan.checks.filter((c) => c.status === 'fail').length} produced findings, ${scan.checks.filter((c) => c.status === 'error').length} errored. No request left the scope allowlist, and no third-party host was contacted.`,
    { size: 9.5, gap: 4 },
  );

  text('Findings', { size: 13, font: 'times', style: 'bold', gap: 3 });
  scan.findings.forEach((finding, index) => {
    pageBreak(40);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10);
    doc.setTextColor(ACCENT[0], ACCENT[1], ACCENT[2]);
    doc.text(`${String(index + 1).padStart(2, '0')}  ${finding.score.toFixed(1)}  ${finding.severity.toUpperCase()}`, M, y);
    y += 5;
    text(finding.title, { size: 11.5, font: 'times', style: 'bold', gap: 1 });
    text(
      `${finding.ruleId} · ${finding.cwe} · OWASP ${finding.owasp.id} ${finding.owasp.name} · ${finding.location} · confidence ${finding.confidence}`,
      { size: 8, color: SOFT, gap: 2.5 },
    );
    text('Observed', { size: 8, style: 'bold', color: SOFT, gap: 1 });
    text(finding.evidence, { size: 8.5, font: 'courier', gap: 3 });
    text(finding.detail, { size: 9.5, gap: 2 });
    text('Fix', { size: 8, style: 'bold', color: SOFT, gap: 1 });
    text(finding.remediation, { size: 9.5, gap: 2 });
    text(`Vector ${finding.vector}`, { size: 8, font: 'courier', color: SOFT, gap: 5 });
    hr(4);
  });

  pageBreak(30);
  text('Appendix A — response headers as served', { size: 13, font: 'times', style: 'bold', gap: 2 });
  const headers = scan.pages[0]?.headers ?? [];
  for (const header of headers) {
    pageBreak(5);
    doc.setFont('courier', 'normal');
    doc.setFontSize(8);
    doc.setTextColor(INK[0], INK[1], INK[2]);
    const value = header.value.length > 96 ? `${header.value.slice(0, 96)}...` : header.value;
    doc.text(`${header.name}: ${value}`, M, y);
    y += 4;
  }
  y += 4;

  pageBreak(24);
  text('Appendix B — artefact probes', { size: 13, font: 'times', style: 'bold', gap: 2 });
  for (const probe of scan.resources) {
    text(`${probe.path} -> ${probe.status || 'error'} (${probe.note})`, { size: 8.5, font: 'courier', gap: 1 });
  }
  y += 3;

  text('Appendix C — checks that passed', { size: 13, font: 'times', style: 'bold', gap: 2 });
  const passed = scan.checks.filter((check) => check.status === 'pass');
  for (const check of passed) {
    text(`${check.id}  ${check.title}`, { size: 8.5, gap: 0.6 });
  }

  const pages = doc.getNumberOfPages();
  for (let page = 1; page <= pages; page += 1) {
    doc.setPage(page);
    doc.setDrawColor(RULE[0], RULE[1], RULE[2]);
    doc.setLineWidth(0.2);
    doc.line(M, PAGE_H - 16, PAGE_W - M, PAGE_H - 16);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.5);
    doc.setTextColor(SOFT[0], SOFT[1], SOFT[2]);
    doc.text('VulnScope · assessment of the bundled demo target', M, PAGE_H - 12);
    doc.text(`${page} / ${pages}`, PAGE_W - M, PAGE_H - 12, { align: 'right' });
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
