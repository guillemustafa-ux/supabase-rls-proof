import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import pg from 'pg';
import { supabaseEnv } from './env';

/**
 * The free self-check (self-check/rls-self-check.sql) gets pasted into other
 * people's Supabase SQL editors, so it is pinned here against the same
 * footguns the suite uses, plus a few policy shapes the footguns don't cover.
 *
 * Every scenario runs on a public schema REBUILT FROM THE MIGRATIONS inside a
 * transaction that is always rolled back. That keeps this file independent of
 * whatever the live schema holds: `npm run footgun <name>` leaves a footgun
 * applied while the whole suite runs, and these tests must neither mistake it
 * for the baseline nor fail because of it.
 */

const repo = new URL('../', import.meta.url);
const read = (path: string) => readFileSync(new URL(path, repo), 'utf8');

const selfCheckSql = read('self-check/rls-self-check.sql');
const migrations = readdirSync(new URL('supabase/migrations/', repo))
  .filter((file) => file.endsWith('.sql'))
  .sort()
  .map((file) => read(`supabase/migrations/${file}`));
const manifest: Record<string, unknown> = JSON.parse(read('footguns/manifest.json'));

interface Finding {
  check_id: string;
  severity: 'high' | 'medium' | 'info';
  object: string;
  detail: string;
  why: string;
  advisor_overlap: string;
}

/** What a test pins: which check fired, how loud, on what, and whether the Security Advisor already flags it. */
interface Expected {
  check_id: string;
  severity: Finding['severity'];
  object: string;
  advisor: 'yes' | 'no';
}

const expected = (finding: Finding): Expected => ({
  check_id: finding.check_id,
  severity: finding.severity,
  object: finding.object,
  advisor: finding.advisor_overlap.startsWith('yes:') ? 'yes' : 'no',
});

const footguns: Array<[string, Expected[]]> = [
  ['01-rls-disabled', [{ check_id: 'C01_rls_disabled', severity: 'high', object: 'public.projects', advisor: 'yes' }]],
  ['02-org-from-user-metadata', [{ check_id: 'C02_user_metadata_in_policy', severity: 'high', object: 'public.projects', advisor: 'yes' }]],
  ['03-view-without-security-invoker', [{ check_id: 'C03_view_without_security_invoker', severity: 'high', object: 'public.project_overview', advisor: 'yes' }]],
  ['04-security-definer-leak', [{ check_id: 'C04_security_definer_function', severity: 'high', object: 'public.get_org_projects(p_org_id uuid)', advisor: 'yes' }]],
  ['05-update-ownership-only-check', [{ check_id: 'C05_update_check_skips_columns', severity: 'medium', object: 'public.projects', advisor: 'no' }]],
];

const inline: Array<[string, string, Expected[]]> = [
  [
    'C06: SELECT USING (true)',
    `create policy "c06" on public.projects for select to authenticated using (true)`,
    [{ check_id: 'C06_policy_using_allows_every_row', severity: 'high', object: 'public.projects', advisor: 'no' }],
  ],
  [
    'C06: SELECT for anyone signed in, auth.uid() IS NOT NULL',
    `create policy "c06" on public.projects for select to authenticated using ((select auth.uid()) is not null)`,
    [{ check_id: 'C06_policy_using_allows_every_row', severity: 'high', object: 'public.projects', advisor: 'no' }],
  ],
  [
    "C06: SELECT for anyone signed in, auth.role() = 'authenticated'",
    `create policy "c06" on public.projects for select to authenticated using (auth.role() = 'authenticated')`,
    [{ check_id: 'C06_policy_using_allows_every_row', severity: 'high', object: 'public.projects', advisor: 'no' }],
  ],
  [
    'C06: UPDATE USING (true), which the Advisor does flag',
    `create policy "c06" on public.projects for update to authenticated using (true) with check (public.is_org_member(org_id))`,
    [{ check_id: 'C06_policy_using_allows_every_row', severity: 'high', object: 'public.projects', advisor: 'yes' }],
  ],
  [
    'C06: UPDATE USING (true) on a partitioned table, which the Advisor does not flag',
    `create table public.events (id uuid not null, org_id uuid not null) partition by list (org_id);
     alter table public.events enable row level security;
     create policy "c06" on public.events for update to authenticated using (true)`,
    [{ check_id: 'C06_policy_using_allows_every_row', severity: 'high', object: 'public.events', advisor: 'no' }],
  ],
  [
    'C05: WITH CHECK (true), which the Advisor flags as always true',
    `create policy "c05" on public.projects for update to authenticated
       using (public.is_org_member(org_id)) with check (true)`,
    [{ check_id: 'C05_update_check_skips_columns', severity: 'medium', object: 'public.projects', advisor: 'yes' }],
  ],
  [
    'C06: a RESTRICTIVE tenant policy on the same table downgrades it to info',
    `create policy "c06" on public.projects for select to authenticated using (true);
     create policy "tenant" on public.projects as restrictive for select to authenticated using (public.is_org_member(org_id))`,
    [{ check_id: 'C06_policy_using_allows_every_row', severity: 'info', object: 'public.projects', advisor: 'no' }],
  ],
  [
    'C07: INSERT WITH CHECK (true)',
    `create policy "c07" on public.projects for insert to authenticated with check (true)`,
    [{ check_id: 'C07_insert_check_allows_any_row', severity: 'high', object: 'public.projects', advisor: 'yes' }],
  ],
  [
    'C07: INSERT for anyone signed in',
    `create policy "c07" on public.projects for insert to authenticated with check (auth.uid() is not null)`,
    [{ check_id: 'C07_insert_check_allows_any_row', severity: 'high', object: 'public.projects', advisor: 'no' }],
  ],
  [
    'C02: user metadata read from auth.users.raw_user_meta_data',
    `create policy "c02" on public.projects for select to authenticated using (
       exists (select 1 from auth.users u
               where u.id = auth.uid() and (u.raw_user_meta_data ->> 'org_id')::uuid = org_id))`,
    [{ check_id: 'C02_user_metadata_in_policy', severity: 'high', object: 'public.projects', advisor: 'no' }],
  ],
  [
    'C02: user metadata read through a helper function',
    `create function public.current_org() returns uuid language sql stable set search_path = ''
       as $$ select ((select auth.jwt()) -> 'user_metadata' ->> 'org_id')::uuid $$;
     create policy "c02" on public.projects for select to authenticated using (org_id = public.current_org())`,
    [{ check_id: 'C02_user_metadata_in_policy', severity: 'high', object: 'public.projects', advisor: 'no' }],
  ],
];

describe('self-check', () => {
  let db: pg.Client;
  let baseline: Finding[];

  /**
   * Rebuild public from the migrations, apply `change`, run the self-check in
   * a transaction that can no longer write, then roll everything back.
   */
  async function selfCheckOn(change = ''): Promise<Finding[]> {
    await db.query('begin');
    try {
      await db.query('drop schema public cascade');
      await db.query('create schema public');
      for (const migration of migrations) await db.query(migration);
      if (change) await db.query(change);
      await db.query('set transaction read only'); // any write by the self-check would now error
      const { rows } = await db.query<Finding>(selfCheckSql);
      return rows;
    } finally {
      await db.query('rollback');
    }
  }

  /** Findings the change introduced on top of the clean baseline. */
  async function introducedBy(change: string): Promise<Expected[]> {
    const findings = await selfCheckOn(change);
    return findings
      .filter((f) => !baseline.some((b) => b.check_id === f.check_id && b.object === f.object))
      .map(expected);
  }

  beforeAll(async () => {
    db = new pg.Client({ connectionString: supabaseEnv().dbUrl });
    await db.connect();
    baseline = await selfCheckOn();
  });

  afterAll(async () => {
    await db.end();
  });

  it('baseline: the clean schema has no high finding', () => {
    console.log(`self-check on the clean baseline:\n${JSON.stringify(baseline, null, 2)}`);
    expect(baseline.filter((f) => f.severity === 'high')).toEqual([]);
  });

  it('baseline: the pinned SECURITY DEFINER helper is_org_member is reported as info, nothing louder', () => {
    expect(baseline.map(expected)).toEqual([
      { check_id: 'C04_security_definer_function', severity: 'info', object: 'public.is_org_member(p_org_id uuid)', advisor: 'yes' },
    ]);
  });

  it('every footgun in footguns/manifest.json has a self-check expectation', () => {
    expect(footguns.map(([name]) => name).sort()).toEqual(Object.keys(manifest).sort());
  });

  it.each(footguns)('footgun %s: the self-check reports exactly the expected finding', async (name, findings) => {
    expect(await introducedBy(read(`footguns/${name}.sql`))).toEqual(findings);
  });

  it.each(inline)('%s', async (_label, sql, findings) => {
    expect(await introducedBy(sql)).toEqual(findings);
  });

  it('the plan scans only pg_catalog, never an application table', async () => {
    const { rows } = await db.query(`explain (verbose, costs off) ${selfCheckSql}`);
    const plan = rows.map((r) => r['QUERY PLAN'] as string);
    const scannedSchemas = plan
      .filter((line) => /\bScan\b/.test(line))
      .flatMap((line) => [...line.matchAll(/ on ([\w"]+)\.[\w"]+/g)].map((m) => m[1]));
    expect(scannedSchemas.length).toBeGreaterThan(0);
    expect([...new Set(scannedSchemas)]).toEqual(['pg_catalog']);
  });
});

// No database needed: this guard must report on its own even when an edit
// breaks the database tests above.
describe('self-check file', () => {
  it('is exactly one SELECT statement, with no DDL or DML in it', () => {
    const statements = codeOnly(selfCheckSql)
      .split(';')
      .map((s) => s.trim())
      .filter(Boolean);
    expect(statements).toHaveLength(1);
    expect(statements[0]).toMatch(/^(with|select)\b/i);
    expect(statements[0]).not.toMatch(
      /\b(insert|update|delete|merge|truncate|copy|grant|revoke|alter|create|drop|call|do|set|reset|lock|vacuum|analyze|refresh|comment|execute|prepare|listen|notify)\b/i,
    );
  });
});

/**
 * Blank out comments, string literals, quoted identifiers and dollar-quoted
 * bodies, so a `;` or a keyword inside them is not mistaken for code.
 */
function codeOnly(sql: string): string {
  let out = '';
  let i = 0;
  while (i < sql.length) {
    const rest = sql.slice(i);
    if (rest.startsWith('--')) {
      const end = sql.indexOf('\n', i);
      i = end === -1 ? sql.length : end;
      continue;
    }
    if (rest.startsWith('/*')) {
      const end = sql.indexOf('*/', i + 2);
      i = end === -1 ? sql.length : end + 2;
      out += ' ';
      continue;
    }
    const dollar = rest.match(/^\$[A-Za-z_]*\$/);
    if (dollar) {
      const end = sql.indexOf(dollar[0], i + dollar[0].length);
      i = end === -1 ? sql.length : end + dollar[0].length;
      out += " '' ";
      continue;
    }
    const quote = sql[i];
    if (quote === "'" || quote === '"') {
      let j = i + 1;
      while (j < sql.length && !(sql[j] === quote && sql[j + 1] !== quote)) j += sql[j] === quote ? 2 : 1;
      i = j + 1;
      out += ` ${quote}${quote} `;
      continue;
    }
    out += sql[i];
    i += 1;
  }
  return out;
}
