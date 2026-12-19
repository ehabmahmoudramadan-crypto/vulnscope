export type Dir = 'a' | 'b' | 'c';

export interface Direction {
  id: Dir;
  code: string;
  name: string;
  audience: string;
  density: string;
}

export const DIRECTIONS: Direction[] = [
  {
    id: 'a',
    code: 'A',
    name: 'Triage console',
    audience: 'The analyst who runs this daily and lives in the finding list.',
    density: 'dense',
  },
  {
    id: 'b',
    code: 'B',
    name: 'Audit ledger',
    audience: 'The assessor producing a record a client will read, print and keep.',
    density: 'readable',
  },
  {
    id: 'c',
    code: 'C',
    name: 'Signal board',
    audience: 'The lead who needs the shape of the risk in five seconds.',
    density: 'overview',
  },
];

export function readDirection(): Dir {
  const value = window.location.hash.replace('#', '').toLowerCase();
  return value === 'b' || value === 'c' ? value : 'a';
}
