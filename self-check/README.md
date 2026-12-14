# Supabase RLS self-check

A free, read-only SQL script that lists the Row Level Security shapes most
often behind real Supabase data leaks, including several that Supabase's own
Security Advisor does not flag. Each row it returns tells you, in one plain
line, what could go wrong and whether the Advisor already shows it.

File: [`rls-self-check.sql`](rls-self-check.sql)

## How to run it

1. Open your project in the Supabase Dashboard.
2. Go to **SQL Editor** and click **New query**.
3. Paste the whole contents of `rls-self-check.sql`.
4. Click **Run**.

If your Data API exposes schemas other than `public`, add them to the first
CTE before running, one row per schema:

```sql
with exposed_schemas (nspname) as (
  values ('public'::name), ('api'::name)
),
```

It also runs unchanged with psql:

```
psql "$DATABASE_URL" -f self-check/rls-self-check.sql
```

## What it reads, and what it does not

- **Reads only the schema's shape**, from the Postgres system catalog
  (`pg_catalog`): which tables have RLS on, the text of each policy, which
  roles hold which grants, view options, and the settings and source text of
  functions (searched for two patterns, never returned).
- **Reads no rows.** It never selects from your tables, views or `auth.users`.
- **Changes nothing.** It is one `SELECT` statement: no `CREATE`, `ALTER`,
  `GRANT`, `INSERT` or anything else.
- **Sends nothing anywhere.** It runs inside your own SQL Editor, and the
  results are shown only to you.

The test suite in this repo enforces the first three: the file must parse as exactly
one statement starting with `WITH`/`SELECT` and containing no DDL or DML
keyword; its query plan must scan only `pg_catalog` tables; and every test
that executes it does so inside a transaction set to `READ ONLY`, where any
write would error.

## How to read the result

The script returns one row per finding, highest severity first:

| Column | Meaning |
|--------|---------|
| `check_id` | Which check fired (C01 to C07, below) |
| `severity` | `high`, `medium` or `info`: what to test first |
| `object` | `schema.table`, `schema.view` or `schema.function(args)` |
| `detail` | The exact policy, grant or setting that matched |
| `why` | One plain-English line on what could go wrong |
| `advisor_overlap` | `yes: <lint>` if the Security Advisor already flags this row, `no: <reason>` if it does not |

**This is a shape check, not proof of a leak.** A finding is a pattern worth
testing with a real user token. It is not a confirmed hole: another policy, a
grant or your app code may close it.

**An empty result is not a pass either.** It means none of these seven shapes
was found. It does not mean your data is isolated. Only behavioural tests,
run as real signed-in users, show that, like the suite in this repo.

## The checks

| ID | Severity | What it detects | Security Advisor overlap |
|----|----------|-----------------|--------------------------|
| `C01_rls_disabled` | high if `anon`/`authenticated` hold any table grant, else info | Table in an exposed schema with RLS disabled | **yes**: `0013_rls_disabled_in_public` (regular tables the API roles can `SELECT`), plus `0007_policy_exists_rls_disabled` when the table has policies |
| `C02_user_metadata_in_policy` | high (info if the policy does not apply to `anon`/`authenticated`/`public`) | Policy that reads `user_metadata` or `raw_user_meta_data`, in its own expression **or through a function it calls** | **partial**: `0015_rls_references_user_metadata` matches only `auth.jwt()` or `request.jwt.claims` followed by `user_metadata` in the policy text. Reading `auth.users.raw_user_meta_data`, or going through a helper function, is **not** flagged |
| `C03_view_without_security_invoker` | high if the API roles can `SELECT` it, else info | View in an exposed schema without `security_invoker`, so it runs with its owner's rights and skips RLS | **yes**: `0010_security_definer_view` (views the API roles can `SELECT`) |
| `C04_security_definer_function` | high: returns rows or JSON and its body never mentions `auth.uid()`, `auth.jwt()`, `auth.role()` or `request.jwt`; medium: returns data, is `VOLATILE` or leaves `search_path` unpinned; info: returns one value with `search_path` pinned | `SECURITY DEFINER` function in an exposed schema that `anon` or `authenticated` can execute (trigger functions are skipped) | **yes**: `0028_anon_security_definer_function_executable`, `0029_authenticated_security_definer_function_executable`, and `0011_function_search_path_mutable` when `search_path` is not pinned. The Advisor gives them all the same level; the value here is the ranking |
| `C05_update_check_skips_columns` | medium | `UPDATE` or `ALL` policy whose `WITH CHECK` does not mention a column its `USING` reads, so a row can be saved with a new value there (for example moved into another tenant) | **partial**: no lint compares `USING` with `WITH CHECK`; `0024_rls_policy_always_true` flags the policy only when its `WITH CHECK` is a literal `true`/`1=1` |
| `C06_policy_using_allows_every_row` | high if the table has an owner/tenant-looking column (`org_id`, `user_id`, `created_by`, ...), else medium; info when a `RESTRICTIVE` policy also applies | Permissive policy for `anon`/`authenticated`/`public` whose `USING` is always true or only checks that someone is signed in: `true`, `1 = 1`, `auth.uid() IS NOT NULL`, `auth.jwt() IS NOT NULL`, `auth.role() = 'authenticated'` | **partial**: `0024_rls_policy_always_true` flags a literal `true`/`1=1` in `USING` on `UPDATE`, `DELETE` and `ALL` only, or in `WITH CHECK`, and only on regular tables. It skips `SELECT` policies on purpose and never matches sign-in-only checks |
| `C07_insert_check_allows_any_row` | same as C06 | Permissive `INSERT` or `ALL` policy for the API roles whose `WITH CHECK` accepts any row (same expressions as C06) | **partial**: `0024_rls_policy_always_true` flags a literal `true`/`1=1`, not sign-in-only checks |

The checks marked **no** or **partial** are the reason this script exists.
The `advisor_overlap` column is computed per row with each lint's own
conditions, so it says `yes` only where the Advisor would flag that row.

### Where `advisor_overlap` comes from

The Security Advisor runs [splinter](https://github.com/supabase/splinter),
Supabase's open-source Postgres linter. The overlap above was read from the
SQL of each lint at splinter `main`, commit `cc529aa` (2026-11-17):

- [`lints/`](https://github.com/supabase/splinter/tree/cc529aa9d3eeffd2e64576c7591e60b22abd205c/lints), especially
  [`0007`](https://github.com/supabase/splinter/blob/cc529aa9d3eeffd2e64576c7591e60b22abd205c/lints/0007_policy_exists_rls_disabled.sql),
  [`0010`](https://github.com/supabase/splinter/blob/cc529aa9d3eeffd2e64576c7591e60b22abd205c/lints/0010_security_definer_view.sql),
  [`0011`](https://github.com/supabase/splinter/blob/cc529aa9d3eeffd2e64576c7591e60b22abd205c/lints/0011_function_search_path_mutable.sql),
  [`0013`](https://github.com/supabase/splinter/blob/cc529aa9d3eeffd2e64576c7591e60b22abd205c/lints/0013_rls_disabled_in_public.sql),
  [`0015`](https://github.com/supabase/splinter/blob/cc529aa9d3eeffd2e64576c7591e60b22abd205c/lints/0015_rls_references_user_metadata.sql),
  [`0024`](https://github.com/supabase/splinter/blob/cc529aa9d3eeffd2e64576c7591e60b22abd205c/lints/0024_rls_policy_always_true.sql),
  [`0028`](https://github.com/supabase/splinter/blob/cc529aa9d3eeffd2e64576c7591e60b22abd205c/lints/0028_anon_security_definer_function_executable.sql),
  [`0029`](https://github.com/supabase/splinter/blob/cc529aa9d3eeffd2e64576c7591e60b22abd205c/lints/0029_authenticated_security_definer_function_executable.sql)
- The lint list in the Supabase docs:
  <https://supabase.com/docs/guides/database/database-linter> (it calls 0024
  `0024_permissive_rls_policy`; splinter's file is `0024_rls_policy_always_true`)

It was then checked by running splinter's compiled
[`splinter.sql`](https://github.com/supabase/splinter/blob/cc529aa9d3eeffd2e64576c7591e60b22abd205c/splinter.sql)
against the local stack with each footgun and each extra test scenario
applied: every `yes` row matched a splinter result and no `no` row did. Your
project's Dashboard may run a different splinter version than that commit.

## Limits

- **Heuristics.** C05 finds columns by name in the policy text Postgres
  prints back, so a column name inside a string literal (`->> 'org_id'`)
  counts as mentioned. C06 and C07 recognise a fixed list of always-true
  expressions, not every way to write one. C04's "reads the caller" is a text
  match on the function body: a body that mentions `auth.uid()`/`auth.jwt()`
  may still check them wrongly, and a body that leaves the check to a helper
  function is reported as if it had none. The owner/tenant column in C06/C07
  is guessed from its name. Any `RESTRICTIVE` policy for the same command
  downgrades C06/C07 to info, even an MFA check or one for another role.
- **Only the schemas you list** in `exposed_schemas`. Objects owned by
  extensions are skipped. Policies on `storage.objects` (Storage buckets) are
  not checked. If you add a schema that splinter excludes (`auth`, `storage`,
  `realtime`, `graphql_public`, `vault`, `extensions`, ...), `advisor_overlap`
  can say `yes` where the Advisor reports nothing.
- **Postgres 15 or later**, for `security_invoker` on views (every current
  Supabase project).
- **Not flagged on purpose:** a permissive policy with no `USING` (or an
  `INSERT` policy with no `WITH CHECK`). Postgres treats it as deny-all, which
  was verified on the local stack (Postgres 17), so it is not a leak.
- **No behaviour.** It cannot see app code, Edge Functions, `service_role`
  keys shipped to clients, or what your data actually contains.

## How it is tested here

`tests/self-check.test.ts` runs the script on a `public` schema rebuilt from
`supabase/migrations/` inside a transaction that is always rolled back, so the
result never depends on what the live database holds:

- on the clean baseline it returns no `high` finding (only `is_org_member` as
  `info`);
- each of the five footguns in `footguns/` makes it return exactly the
  expected finding;
- inline scenarios cover C02 through `raw_user_meta_data` and through a helper
  function, C05 with a literal `WITH CHECK (true)`, C06 (`true`, sign-in-only,
  `UPDATE`, a partitioned table, the `RESTRICTIVE` downgrade) and C07;
- the file is one `SELECT` statement and its plan scans only `pg_catalog`.
