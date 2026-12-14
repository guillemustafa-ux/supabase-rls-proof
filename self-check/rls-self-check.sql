-- Supabase RLS self-check (read-only)
-- https://github.com/guillemustafa-ux/supabase-rls-proof/tree/main/self-check
--
-- HOW TO RUN: Supabase Dashboard > SQL Editor > New query > paste this whole
-- file > Run. It also runs as-is with psql.
--
-- WHAT IT READS: this is ONE SELECT statement over the Postgres system catalog
-- (pg_catalog). It reads the SHAPE of your schema -- RLS switches, policies,
-- grants, views and functions -- and never a single row of your tables. It
-- creates nothing, changes nothing and sends nothing anywhere.
--
-- HOW TO READ THE RESULT: every row is a shape worth testing, not proof of a
-- leak. An empty result is not a pass either: it only means none of the seven
-- shapes below was found.
--
--   check_id         C01..C07 (see self-check/README.md)
--   severity         high | medium | info -- what to test first
--   object           schema.table, schema.view or schema.function(args)
--   detail           the policy, grant or setting that matched
--   why              one plain-English line on what could go wrong
--   advisor_overlap  does Supabase's Security Advisor (the open-source
--                    splinter linter) already flag this row? 'yes: <lint>' or
--                    'no: <reason>'
--
-- EXPOSED SCHEMAS: if your Data API exposes more schemas than public, add one
-- row per schema to the first CTE, e.g.  values ('public'::name), ('api'::name)
with exposed_schemas (nspname) as (
  values ('public'::name)
),

-- Always-true or "anyone signed in" expressions, after lower-casing and
-- removing whitespace and parentheses: true, 1 = 1, auth.uid() IS NOT NULL,
-- auth.jwt() IS NOT NULL, auth.role() = 'authenticated' (with or without the
-- (select ...) wrapper).
trivial_expression (pattern) as (
  values ('^(true|1=1|(select)?auth\.(uid|jwt)(as(uid|jwt))?isnotnull|(select)?auth\.role(asrole)?=''authenticated''(::text)?)$')
),

-- Tables and views in the exposed schemas, minus objects owned by extensions.
api_relations as (
  select
    c.oid,
    c.relkind,
    c.relrowsecurity,
    c.reloptions,
    format('%I.%I', n.nspname, c.relname) as object,
    concat_ws('; ',
      'anon: ' || nullif(array_to_string(array(
        select g.priv from unnest(array['SELECT', 'INSERT', 'UPDATE', 'DELETE']) as g (priv)
        where has_table_privilege('anon', c.oid, g.priv)), ', '), ''),
      'authenticated: ' || nullif(array_to_string(array(
        select g.priv from unnest(array['SELECT', 'INSERT', 'UPDATE', 'DELETE']) as g (priv)
        where has_table_privilege('authenticated', c.oid, g.priv)), ', '), '')
    ) as api_grants,
    has_table_privilege('anon', c.oid, 'SELECT')
      or has_table_privilege('authenticated', c.oid, 'SELECT') as api_can_select
  from pg_catalog.pg_class c
  join pg_catalog.pg_namespace n on n.oid = c.relnamespace
  join exposed_schemas s on s.nspname = n.nspname
  where c.relkind in ('r', 'p', 'v')
    and not exists (
      select 1 from pg_catalog.pg_depend d
      where d.classid = 'pg_catalog.pg_class'::regclass and d.objid = c.oid and d.deptype = 'e'
    )
),

policies as (
  select
    t.oid as table_oid,
    t.object,
    t.relkind,
    t.relrowsecurity,
    p.oid as policy_oid,
    p.polname,
    p.polcmd,
    case p.polcmd
      when 'r' then 'SELECT' when 'a' then 'INSERT' when 'w' then 'UPDATE'
      when 'd' then 'DELETE' else 'ALL'
    end as cmd,
    p.polpermissive,
    pg_get_expr(p.polqual, p.polrelid) as using_expr,
    pg_get_expr(p.polwithcheck, p.polrelid) as check_expr,
    array_to_string(array(
      select case when r.role_oid = 0 then 'public' else r.role_oid::regrole::text end
      from unnest(p.polroles) as r (role_oid)
      order by 1
    ), ', ') as roles,
    exists (
      select 1 from unnest(p.polroles) as r (role_oid)
      where r.role_oid = 0 or r.role_oid::regrole::text in ('anon', 'authenticated')
    ) as applies_to_api,
    exists (
      select 1 from pg_catalog.pg_attribute a
      where a.attrelid = p.polrelid and a.attnum > 0 and not a.attisdropped
        and (a.attname ~ '(^|_)(org|organization|organisation|tenant|team|workspace|account|company|customer|client|user|owner|member|profile)_?id$'
             or a.attname in ('created_by', 'owner'))
    ) as has_owner_column,
    exists (
      select 1 from pg_catalog.pg_policy r
      where r.polrelid = p.polrelid and not r.polpermissive and r.polcmd in (p.polcmd, '*')
    ) as has_restrictive
  from pg_catalog.pg_policy p
  join api_relations t on t.oid = p.polrelid
),

policy_shapes as (
  select
    s.*,
    -- Whether splinter 0024 flags this policy at all, with that lint's own
    -- conditions: regular tables with RLS on, permissive, for anon,
    -- authenticated or public, and a literal true in USING (UPDATE, DELETE,
    -- ALL) or in WITH CHECK (any command), or a missing WITH CHECK that lets
    -- every write through. Used only to compute advisor_overlap.
    s.relkind = 'r' and s.relrowsecurity and s.polpermissive and s.applies_to_api and (
      (s.cmd in ('UPDATE', 'DELETE', 'ALL') and (s.using_literal_true or s.using_expr is null))
      or s.check_literal_true
      or (s.check_expr is null and s.cmd = 'INSERT')
      or (s.check_expr is null and s.cmd in ('UPDATE', 'ALL') and s.using_literal_true)
    ) as flagged_by_0024
  from (
    select
      p.*,
      lower(regexp_replace(coalesce(p.using_expr, ''), '[\s()]', '', 'g')) ~ e.pattern as using_trivial,
      lower(regexp_replace(coalesce(p.check_expr, ''), '[\s()]', '', 'g')) ~ e.pattern as check_trivial,
      -- splinter 0024's own normalization
      replace(replace(replace(lower(coalesce(p.using_expr, '')), ' ', ''), e'\n', ''), e'\t', '')
        in ('true', '(true)', '1=1', '(1=1)') as using_literal_true,
      replace(replace(replace(lower(coalesce(p.check_expr, '')), ' ', ''), e'\n', ''), e'\t', '')
        in ('true', '(true)', '1=1', '(1=1)') as check_literal_true
    from policies p
    cross join trivial_expression e
  ) s
),

-- Policies that read user_metadata directly, or call a function that does.
metadata_policies as (
  select
    p.*,
    concat_ws(' ', p.using_expr, p.check_expr) ~* '(user_metadata|raw_user_meta_data)' as reads_directly,
    (
      select string_agg(format('%I.%I()', fn.nspname, f.proname), ', ' order by f.proname)
      from pg_catalog.pg_depend d
      join pg_catalog.pg_proc f on f.oid = d.refobjid
      join pg_catalog.pg_namespace fn on fn.oid = f.pronamespace
      where d.classid = 'pg_catalog.pg_policy'::regclass
        and d.objid = p.policy_oid
        and d.refclassid = 'pg_catalog.pg_proc'::regclass
        and case when f.prosrc <> '' then f.prosrc else pg_get_functiondef(f.oid) end
            ~* '(user_metadata|raw_user_meta_data)'
    ) as via_functions
  from policies p
),

-- UPDATE/ALL policies: columns USING reads that WITH CHECK never mentions.
update_policies as (
  select
    p.*,
    array(
      select a.attname::text
      from pg_catalog.pg_attribute a
      cross join lateral (
        select '\m' || regexp_replace(a.attname, '([^[:alnum:]_])', '\\\1', 'g') || '\M(?!\s*\()' as word
      ) w
      where a.attrelid = p.table_oid and a.attnum > 0 and not a.attisdropped
        and p.using_expr ~ w.word
        and not p.check_expr ~ w.word
      order by a.attnum
    ) as unchecked_columns
  from policy_shapes p
  where p.cmd in ('UPDATE', 'ALL') and p.applies_to_api
    and p.using_expr is not null and p.check_expr is not null
),

definer_functions as (
  select
    format('%I.%I(%s)', n.nspname, p.proname, pg_get_function_identity_arguments(p.oid)) as object,
    has_function_privilege('anon', p.oid, 'EXECUTE') as anon_can_call,
    has_function_privilege('authenticated', p.oid, 'EXECUTE') as authenticated_can_call,
    exists (
      select 1 from unnest(coalesce(p.proconfig, '{}')) as cfg (setting)
      where cfg.setting like 'search_path=%'
    ) as pins_search_path,
    p.proretset or rt.typtype = 'c'
      or p.prorettype in ('record'::regtype, 'json'::regtype, 'jsonb'::regtype) as returns_data,
    p.provolatile = 'v' as may_write,
    case when p.prosrc <> '' then p.prosrc else pg_get_functiondef(p.oid) end
      ~* '(auth\.(uid|jwt|role)\s*\(|request\.jwt)' as reads_caller
  from pg_catalog.pg_proc p
  join pg_catalog.pg_namespace n on n.oid = p.pronamespace
  join exposed_schemas s on s.nspname = n.nspname
  join pg_catalog.pg_type rt on rt.oid = p.prorettype
  where p.prosecdef
    and p.prokind = 'f'
    and p.prorettype not in ('trigger'::regtype, 'event_trigger'::regtype)
    and not exists (
      select 1 from pg_catalog.pg_depend d
      where d.classid = 'pg_catalog.pg_proc'::regclass and d.objid = p.oid and d.deptype = 'e'
    )
),

findings (check_id, severity, object, detail, why, advisor_overlap) as (
  -- C01: table without RLS
  select
    'C01_rls_disabled',
    case when t.api_grants <> '' then 'high' else 'info' end,
    t.object,
    case when t.api_grants <> '' then 'RLS is disabled; API roles hold ' || t.api_grants
         else 'RLS is disabled; anon and authenticated hold no table privileges today' end,
    case when t.api_grants <> ''
         then 'Row Level Security is off, so whoever can call your API uses these privileges on every row of this table.'
         else 'Row Level Security is off; no table-level grant exposes it through the API today (column-level grants are not checked), but one GRANT would expose every row.' end,
    coalesce('yes: ' || nullif(concat_ws(', ',
        case when t.relkind = 'r' and t.api_can_select then '0013_rls_disabled_in_public' end,
        case when t.relkind = 'r' and exists (select 1 from pg_catalog.pg_policy p where p.polrelid = t.oid)
             then '0007_policy_exists_rls_disabled' end), ''),
      'no: 0013 and 0007 only flag regular tables that anon or authenticated can SELECT or that have policies')
  from api_relations t
  where t.relkind in ('r', 'p') and not t.relrowsecurity

  union all

  -- C02: policy trusts user-editable metadata
  select
    'C02_user_metadata_in_policy',
    case when m.applies_to_api then 'high' else 'info' end,
    m.object,
    format('policy %I (%s TO %s) reads user metadata %s', m.polname, m.cmd, m.roles,
      concat_ws(' and ',
        case when m.reads_directly then 'in its expression' end,
        case when m.via_functions is not null then 'through ' || m.via_functions end)),
    'The rule trusts user_metadata, which every signed-in user can edit for themselves, so a user can grant themselves access to other accounts'' rows.',
    case when coalesce(m.using_expr, '') like '%auth.jwt()%user_metadata%'
           or coalesce(m.using_expr, '') like '%current_setting(%request.jwt.claims%)%user_metadata%'
           or coalesce(m.check_expr, '') like '%auth.jwt()%user_metadata%'
           or coalesce(m.check_expr, '') like '%current_setting(%request.jwt.claims%)%user_metadata%'
         then 'yes: 0015_rls_references_user_metadata'
         else 'no: 0015 only matches auth.jwt() or request.jwt.claims followed by user_metadata in the policy text' end
  from metadata_policies m
  where m.reads_directly or m.via_functions is not null

  union all

  -- C03: view that runs with its owner's rights
  select
    'C03_view_without_security_invoker',
    case when t.api_can_select then 'high' else 'info' end,
    t.object,
    case when t.api_can_select then 'view has no security_invoker; API roles hold ' || t.api_grants
         else 'view has no security_invoker; anon and authenticated cannot SELECT it today' end,
    'The view runs as its owner and skips the Row Level Security of the tables it reads, so it can return every customer''s rows to whoever may query it.',
    case when t.api_can_select then 'yes: 0010_security_definer_view'
         else 'no: 0010 only flags views that anon or authenticated can SELECT' end
  from api_relations t
  where t.relkind = 'v'
    and not (lower(coalesce(t.reloptions::text, '{}'))::text[]
             && array['security_invoker=1', 'security_invoker=true', 'security_invoker=yes', 'security_invoker=on'])

  union all

  -- C04: SECURITY DEFINER function the API roles can call
  select
    'C04_security_definer_function',
    case when f.returns_data and not f.reads_caller then 'high'
         when f.returns_data or f.may_write or not f.pins_search_path then 'medium'
         else 'info' end,
    f.object,
    concat_ws('; ',
      'SECURITY DEFINER, executable by ' || concat_ws(', ',
        case when f.anon_can_call then 'anon' end,
        case when f.authenticated_can_call then 'authenticated' end),
      case when f.returns_data then 'returns rows or JSON' else 'returns a single value' end,
      case when f.may_write then 'VOLATILE (may write)' end,
      case when not f.pins_search_path then 'search_path not pinned' end,
      case when not f.reads_caller then 'body never reads auth.uid() or auth.jwt()' end),
    case when f.returns_data and not f.reads_caller
           then 'Callers get the owner''s rights, skipping Row Level Security, and the body never reads the caller''s identity (auth.uid(), auth.jwt()); unless a helper it calls checks that, it returns data to anyone allowed to call it.'
         when f.returns_data or f.may_write or not f.pins_search_path
           then 'API users run this with the owner''s rights, skipping Row Level Security; test that it checks who is calling before it reads or changes anything.'
         else 'Runs with the owner''s rights, returns one value and pins search_path, like a typical helper; that alone does not make it safe, so confirm it only answers about the caller.' end,
    'yes: ' || concat_ws(', ',
      case when f.anon_can_call then '0028_anon_security_definer_function_executable' end,
      case when f.authenticated_can_call then '0029_authenticated_security_definer_function_executable' end,
      case when not f.pins_search_path then '0011_function_search_path_mutable' end)
  from definer_functions f
  where f.anon_can_call or f.authenticated_can_call

  union all

  -- C05: UPDATE/ALL policy whose WITH CHECK skips a column its USING checks
  select
    'C05_update_check_skips_columns',
    'medium',
    u.object,
    format('policy %I (%s TO %s): USING reads %s but WITH CHECK does not -- USING (%s) WITH CHECK (%s)',
      u.polname, u.cmd, u.roles, array_to_string(u.unchecked_columns, ', '),
      left(u.using_expr, 200), left(u.check_expr, 200)),
    'The rule checks a row before an edit but not after it, so a user may save new values in those columns, for example moving a row into another customer''s account.',
    case when u.flagged_by_0024
         then 'yes: 0024_rls_policy_always_true (for the literal true in WITH CHECK, not for the skipped column)'
         else 'no: no Advisor lint compares USING with WITH CHECK' end
  from update_policies u
  where cardinality(u.unchecked_columns) > 0

  union all

  -- C06: permissive policy whose USING lets every row through
  select
    'C06_policy_using_allows_every_row',
    case when p.has_restrictive then 'info' when p.has_owner_column then 'high' else 'medium' end,
    p.object,
    format('permissive policy %I (%s TO %s) USING (%s)%s', p.polname, p.cmd, p.roles, p.using_expr,
      case when p.has_restrictive then '; a RESTRICTIVE policy also applies' else '' end),
    case when p.has_restrictive
         then 'This rule lets every caller through and only a RESTRICTIVE rule narrows it; confirm that rule scopes rows per customer.'
         else 'Everyone this rule covers (any signed-in user, or anyone for anon/public) can reach every row of the table, across all customers.' end,
    case when p.flagged_by_0024
         then 'yes: 0024_rls_policy_always_true'
         else 'no: 0024 skips SELECT policies, sign-in-only checks and partitioned tables' end
  from policy_shapes p
  where p.polpermissive and p.applies_to_api and p.cmd <> 'INSERT' and p.using_trivial

  union all

  -- C07: permissive INSERT/ALL policy whose WITH CHECK accepts any row
  select
    'C07_insert_check_allows_any_row',
    case when p.has_restrictive then 'info' when p.has_owner_column then 'high' else 'medium' end,
    p.object,
    format('permissive policy %I (%s TO %s) WITH CHECK (%s)%s', p.polname, p.cmd, p.roles,
      coalesce(p.check_expr, p.using_expr),
      case when p.has_restrictive then '; a RESTRICTIVE policy also applies' else '' end),
    case when p.has_restrictive
         then 'This rule accepts any new row and only a RESTRICTIVE rule narrows it; confirm that rule stops rows for other customers.'
         else 'Everyone this rule covers can add rows with any values, including rows stamped with another customer''s id.' end,
    case when p.flagged_by_0024
         then 'yes: 0024_rls_policy_always_true'
         else 'no: 0024 only matches a literal true or 1=1, on regular tables' end
  from policy_shapes p
  where p.polpermissive and p.applies_to_api and p.cmd in ('INSERT', 'ALL')
    and (p.check_trivial or (p.check_expr is null and p.cmd = 'ALL' and p.using_trivial))
)

select check_id, severity, object, detail, why, advisor_overlap
from findings
order by
  case severity when 'high' then 1 when 'medium' then 2 else 3 end,
  check_id,
  object;
