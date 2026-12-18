import type { Severity } from './types';

/**
 * CVSS v3.1 base score, implemented from the specification (FIRST, June 2019).
 * Only base metrics are used: VulnScope has no temporal or environmental context
 * for the demo target, so inventing one would be worse than leaving it out.
 */

const AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC: Record<string, number> = { L: 0.77, H: 0.44 };
const PR_UNCHANGED: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 };
const PR_CHANGED: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 };
const UI: Record<string, number> = { N: 0.85, R: 0.62 };
const CIA: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };

export interface ParsedVector {
  AV: string; AC: string; PR: string; UI: string; S: string; C: string; I: string; A: string;
}

export function parseVector(vector: string): ParsedVector {
  const body = vector.replace(/^CVSS:3\.[01]\//, '');
  const out: Record<string, string> = {};
  for (const part of body.split('/')) {
    const [k, v] = part.split(':');
    if (k && v) out[k] = v;
  }
  for (const key of ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A']) {
    if (!out[key]) throw new Error(`CVSS vector is missing ${key}: ${vector}`);
  }
  return out as unknown as ParsedVector;
}

/** The specification's Roundup, which avoids the float drift of a plain Math.ceil. */
function roundup(value: number): number {
  const int = Math.round(value * 100000);
  return int % 10000 === 0 ? int / 100000 : (Math.floor(int / 10000) + 1) / 10;
}

export function scoreVector(vector: string): number {
  const v = parseVector(vector);
  const changed = v.S === 'C';
  const iss = 1 - (1 - CIA[v.C]) * (1 - CIA[v.I]) * (1 - CIA[v.A]);
  const impact = changed
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;
  const pr = changed ? PR_CHANGED[v.PR] : PR_UNCHANGED[v.PR];
  const exploitability = 8.22 * AV[v.AV] * AC[v.AC] * pr * UI[v.UI];
  if (impact <= 0) return 0;
  return changed
    ? roundup(Math.min(1.08 * (impact + exploitability), 10))
    : roundup(Math.min(impact + exploitability, 10));
}

export function severityOf(score: number): Severity {
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  return 'low';
}

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low'];
