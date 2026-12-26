# Sample report: tenant isolation review of a Supabase schema

> **What this is.** A sample of the report format, written up for this repo's
> own schema. The five findings were planted on purpose: each one is a
> footgun in [`footguns/`](footguns/) that re-introduces a real-world RLS
> mistake on top of the clean baseline. Nothing here comes from a client, a
> real application or production data. It is not a penetration test, a
> security audit or a guarantee. It is a test of tenant isolation, in the
> format a client would receive.

## Engagement summary

| Item | Value |
|------|-------|
| Target | `supabase/migrations/20260823000000_multi_tenant_schema.sql`: organizations, memberships, projects, the view `project_overview` and the RPCs `get_org_projects` and `move_project` |
| How it was tested | Two real users signed in with email and password, so every request carries a real `authenticated` JWT; the anon key; one SQL-level check run as `authenticated` with a user's claims; structural checks on the Postgres catalog |
| Where it ran | A local Supabase stack in GitHub Actions. On a client engagement, a throwaway Supabase project built from the client's migrations, never their own project |
| Verdict, vulnerable versions | **HOLD**: each footgun lets at least one cross-tenant read or write through, or fails a structural check |
| Verdict, after the fixes | **PASS** within the scope below: the 14 isolation tests and 3 catalog checks are green (42 of 42 in the whole suite; the other 25 pin the free self-check and this report), CI run [51250711807](https://github.com/guillemustafa-ux/supabase-rls-proof/actions/runs/51250711807) on commit `d958764` |

## Findings

| ID | Finding | Severity (CVSS 3.1) | ASVS 5.0.0 | Retest |
|----|---------|---------------------|------------|--------|
| F01 | RLS disabled on `projects` | 8.1 High | V8.2.2, V8.4.1 | Fixed, PASS |
| F02 | SELECT policy trusts `org_id` from `user_metadata` | 6.5 Medium | V8.3.1, V8.4.1 | Fixed, PASS |
| F03 | View without `security_invoker` | 7.5 High | V8.3.3, V8.4.1 | Fixed, PASS |
| F04 | RPC flipped to `SECURITY DEFINER` | 6.5 Medium | V8.3.3, V8.4.1 | Fixed, PASS |
| F05 | UPDATE policy checks ownership, not the tenant column | 3.1 Low | V8.4.1 | Fixed, PASS |

**How scores are set.** Each score covers only what the failing tests
demonstrate. Impact that the schema suggests but no test showed is listed
under the finding and left out of the vector. F05 is the one exception: its
test runs the statement in SQL, not through the API, so its vector assumes a
write path that reaches the policy and prices that assumption as `AC:H`.
F02 and F04 need the other org's id, which this schema does not list; ids
are not secrets (they show up in URLs, invites and logs), so `AC` stays `L`.

**How ASVS is used.** The IDs are cross-references to the OWASP ASVS 5.0.0
requirements each finding breaks, all from chapter V8 (Authorization). They
are not a compliance claim or an ASVS assessment.

**Evidence.** The failing tests quoted under each finding are copied from
the CI log of run 51244897766, where each footgun leg prints the tests that
went red. Any later run of the `ci` workflow prints the same lists.

### F01 — RLS disabled on `projects` (`01-rls-disabled`)

**CVSS 3.1:** 8.1 High — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`

**What happens.** Row Level Security is off on `public.projects`. The table
is still exposed through the REST API, and the `authenticated` role holds
SELECT, INSERT, UPDATE and DELETE grants on it, so every signed-in user reads
and changes every tenant's projects.

**Evidence (tests that fail with the footgun applied).**

- `tenant isolation select: alice sees org A's projects and nothing from org B`
- `tenant isolation select: bob sees org B's projects and nothing from org A`
- `tenant isolation insert: alice cannot create a project in org B`
- `tenant isolation update: alice cannot touch bob's project (0 rows affected, data intact)`
- `tenant isolation delete: alice cannot delete bob's project`
- `tenant isolation anon: the anon key reads zero rows from every table and view`
- `catalog every table in public has RLS enabled`

Twelve tests fail in total; the seven above carry the finding.

**Also shown, scored separately it would be 7.5 High.** The anon test fails
too: the anon key, which ships in every client bundle, reads the projects of
every tenant without signing in.

**Reproduce.** `npm run footgun 01-rls-disabled`

**Fix.**

```sql
alter table public.projects enable row level security;
```

Baseline migration, line 54, with the four `projects_*_member` policies at
lines 71–86.

**Retest.** PASS. All seven tests are green on the fixed schema, and the CI
leg `footgun 01-rls-disabled: suite must fail` shows they turn red again if
the mistake comes back.

### F02 — SELECT policy trusts `org_id` from `user_metadata` (`02-org-from-user-metadata`)

**CVSS 3.1:** 6.5 Medium — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`

**What happens.** A second, permissive SELECT policy reads the tenant from
`auth.jwt() -> 'user_metadata'`. Any user can edit their own
`user_metadata` with `supabase.auth.updateUser()`, refresh the session and
get a token that names another org. Permissive policies are combined with
OR, so that token reads the other tenant's projects.

**Evidence (tests that fail with the footgun applied).**

- `tenant isolation user_metadata: forging org_id = org B in her own metadata grants alice nothing`
- `tenant isolation rpc: get_org_projects(org B) returns nothing for alice`

The RPC test fails too because it runs later with the same forged session,
and `get_org_projects` is `SECURITY INVOKER`, so the forged-claim policy
applies inside it.

**Reproduce.** `npm run footgun 02-org-from-user-metadata`

**Fix.** Drop the policy. Tenant membership comes from the `memberships`
table through `is_org_member()` (baseline migration, lines 37–50 and 71–73).
A claim that has to live in the token belongs in `app_metadata`, which only
the server can write.

**Retest.** PASS. Both tests are green on the fixed schema.

### F03 — View without `security_invoker` (`03-view-without-security-invoker`)

**CVSS 3.1:** 7.5 High — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`

**What happens.** `project_overview` is recreated without
`security_invoker`. A view runs as its owner by default, and on Supabase the
owner is `postgres`, which bypasses RLS. Anyone allowed to select from the
view sees every tenant's projects and org names, including the anon role.

**Evidence (tests that fail with the footgun applied).**

- `tenant isolation view: project_overview only returns the caller's tenant`
- `tenant isolation anon: the anon key reads zero rows from every table and view`
- `catalog every view in public is security_invoker`

**Reproduce.** `npm run footgun 03-view-without-security-invoker`

**Fix.**

```sql
alter view public.project_overview set (security_invoker = true);
```

The baseline migration creates the view that way, lines 91–95.

**Retest.** PASS. All three tests are green on the fixed schema.

### F04 — RPC flipped to `SECURITY DEFINER` (`04-security-definer-leak`)

**CVSS 3.1:** 6.5 Medium — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`

**What happens.** `get_org_projects` is changed to `SECURITY DEFINER`, the
usual quick fix for a permission error. It now runs as its owner, skips RLS,
and has no access check of its own, so it returns the projects of any org
id it is given. Its `search_path` is also no longer pinned.

**Evidence (tests that fail with the footgun applied).**

- `tenant isolation rpc: get_org_projects(org B) returns nothing for alice`
- `catalog every SECURITY DEFINER function in public pins search_path`

**Not scored.** The anon role holds EXECUTE on the functions in `public`,
so an unauthenticated call is likely to leak as well. No test calls the RPC
with the anon key, so the vector stays at `PR:L`.

**Reproduce.** `npm run footgun 04-security-definer-leak`

**Fix.** Keep the RPC as `SECURITY INVOKER` with a pinned `search_path`, so
the caller's RLS still applies (baseline migration, lines 99–107). If a
function really needs DEFINER, it has to do its own membership check and pin
`search_path = ''`, as `is_org_member()` does.

**Retest.** PASS. Both tests are green on the fixed schema.

### F05 — UPDATE policy checks ownership, not the tenant column (`05-update-ownership-only-check`)

**CVSS 3.1:** 3.1 Low — `CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:N`

**What happens.** The UPDATE policy's `WITH CHECK` asks "is this still my
row" (`created_by = auth.uid()`) instead of "is the new org one I belong
to". A member can move their own project into an org they do not belong to,
which plants a row in another tenant's data.

**Evidence (test that fails with the footgun applied).**

- `tenant isolation update: an UPDATE that reads no column cannot move alice's project into org B (WITH CHECK is the only wall)`

**Why the score is low.** Through this schema's API the move is blocked by
other layers: a filtered UPDATE also has its new row checked against the
SELECT policy, and an unfiltered PATCH is refused by `pg-safeupdate`. The
test reaches the hole by running the UPDATE in SQL as `authenticated`. On a
schema with a write path of that shape, such as a `SECURITY INVOKER` RPC
whose `WHERE` reads only its own parameters, the complexity drops to `AC:L`
and the score rises. See [Footgun 05](README.md#footgun-05-the-hole-other-layers-were-hiding).

**Reproduce.** `npm run footgun 05-update-ownership-only-check`

**Fix.**

```sql
alter policy "projects_update_member" on public.projects
  with check (public.is_org_member(org_id));
```

The baseline migration defines the policy that way, lines 79–82.

**Retest.** PASS. The test is green on the fixed schema.

## Scope and limits

Covered: the SELECT, INSERT, UPDATE and DELETE paths of `projects` with
real user tokens, INSERT into `memberships`, the anon key on every table and
the view, forged `user_metadata` claims, the view, the RPCs and the
structural catalog checks.

Not covered: user-token reads of `organizations` and `memberships`, UPDATE
and DELETE on those two tables, Storage policies, Realtime, Edge Functions,
Auth settings and application code. A PASS speaks only about the cases
tested.

**Redaction on a client report.** Org names, user emails, project refs,
UUIDs and keys are replaced with placeholders such as `<org-B>` and
`<user-2>`. This sample needs none: every name and id in it is synthetic.
