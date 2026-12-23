import { describe, expect, it } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';

/**
 * SAMPLE_REPORT.md is the report format a client would receive, written up for
 * this repo's own footguns. It is static text, so it is pinned here against
 * the sources it describes: every footgun gets a finding, every finding
 * quotes the tests its footgun is documented to break, and every CVSS 3.1
 * score is recomputed from its vector. No database needed.
 */

const repo = new URL('../', import.meta.url);
const reportPath = new URL('SAMPLE_REPORT.md', repo);
const report = existsSync(reportPath) ? readFileSync(reportPath, 'utf8') : '';
const manifest: Record<string, { expectedFailures: string[] }> = JSON.parse(
  readFileSync(new URL('footguns/manifest.json', repo), 'utf8'),
);

/** One "### Fnn ..." section per finding, keyed by the footgun it names. */
function findingSections(): Map<string, { id: string; body: string }> {
  const sections = new Map<string, { id: string; body: string }>();
  const parts = report.split(/^### /m).slice(1);
  for (const part of parts) {
    const heading = part.split('\n', 1)[0];
    const id = heading.match(/^(F\d{2})\b/)?.[1];
    const key = heading.match(/`(\d{2}-[a-z0-9-]+)`/)?.[1];
    if (id && key) sections.set(key, { id, body: part });
  }
  return sections;
}

// CVSS v3.1 base score, as specified in the FIRST CVSS v3.1 specification, section 7.
const weights = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
} as const;

function roundup(value: number): number {
  const intInput = Math.round(value * 100000);
  return intInput % 10000 === 0 ? intInput / 100000 : (Math.floor(intInput / 10000) + 1) / 10;
}

function cvss31(vector: string): number {
  const metrics = Object.fromEntries(
    vector.replace(/^CVSS:3\.1\//, '').split('/').map((pair) => pair.split(':')),
  ) as Record<string, string>;
  const changed = metrics.S === 'C';
  const pr = { N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 }[metrics.PR as 'N' | 'L' | 'H'];
  const c = weights.CIA[metrics.C as 'H' | 'L' | 'N'];
  const i = weights.CIA[metrics.I as 'H' | 'L' | 'N'];
  const a = weights.CIA[metrics.A as 'H' | 'L' | 'N'];
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const exploitability =
    8.22 *
    weights.AV[metrics.AV as 'N' | 'A' | 'L' | 'P'] *
    weights.AC[metrics.AC as 'L' | 'H'] *
    pr *
    weights.UI[metrics.UI as 'N' | 'R'];
  if (impact <= 0) return 0;
  return changed
    ? roundup(Math.min(1.08 * (impact + exploitability), 10))
    : roundup(Math.min(impact + exploitability, 10));
}

function severity(score: number): string {
  if (score === 0) return 'None';
  if (score < 4) return 'Low';
  if (score < 7) return 'Medium';
  if (score < 9) return 'High';
  return 'Critical';
}

const scoreLine = /\*\*CVSS 3\.1:\*\* (\d+\.\d) (Low|Medium|High|Critical) — `(CVSS:3\.1\/[A-Z:/]+)`/;

describe('sample report', () => {
  it('every footgun in footguns/manifest.json has its own finding in SAMPLE_REPORT.md', () => {
    expect(report, 'SAMPLE_REPORT.md is missing').not.toBe('');
    expect([...findingSections().keys()].sort()).toEqual(Object.keys(manifest).sort());
  });

  it('each finding quotes every test its footgun is documented to break', () => {
    const sections = findingSections();
    for (const [key, entry] of Object.entries(manifest)) {
      for (const test of entry.expectedFailures) {
        expect(sections.get(key)?.body ?? '', `${key} should quote "${test}"`).toContain(test);
      }
    }
  });

  it('every CVSS 3.1 vector computes to the score and severity written beside it', () => {
    const sections = findingSections();
    expect(sections.size).toBeGreaterThan(0);
    for (const [key, { body }] of sections) {
      const match = body.match(scoreLine);
      expect(match, `${key} has no CVSS 3.1 line`).not.toBeNull();
      const [, score, label, vector] = match!;
      expect(cvss31(vector).toFixed(1), `${key} ${vector}`).toBe(score);
      expect(severity(Number(score)), `${key} severity`).toBe(label);
    }
  });

  it('the summary table repeats the score of each finding', () => {
    const sections = findingSections();
    expect(sections.size).toBeGreaterThan(0);
    for (const [key, { id, body }] of sections) {
      const [, score, label] = body.match(scoreLine)!;
      const row = report.split('\n').find((line) => line.startsWith(`| ${id} |`));
      expect(row, `summary row for ${id}`).toBeDefined();
      expect(row, `${key} summary row`).toContain(`${score} ${label}`);
    }
  });
});
