-- Static audit: no SECURITY DEFINER function in app_private/public passes
-- user-supplied input (a function parameter, a NEW.* column, or string
-- concatenation building either) into set_config(). This is the failure
-- mode that would make set_config() a real vector even after switching
-- the internal-write trust check to current_user (see
-- internal_write_signal_forgery.test.sql): if some future SECURITY
-- DEFINER function did `set_config('app.some_flag', NEW.body, true)` or
-- similar, a client could smuggle arbitrary values into a GUC a trigger
-- might trust. Every current set_config() call site is a fixed string
-- literal (the moderation block-reason channel in
-- app_private.moderate_message) — this test both proves that and stands
-- as a regression guard if someone adds a new call later.
--
-- Run with: supabase db reset && supabase test db

begin;
select plan(2);

create temporary table t_set_config_calls as
select p.oid, n.nspname, p.proname, call_arr[1] as call
from pg_proc p
join pg_namespace n on n.oid = p.pronamespace
cross join lateral regexp_matches(
  pg_get_functiondef(p.oid), 'set_config\s*\([^)]*\)', 'g'
) as call_arr
where n.nspname in ('app_private', 'public')
  and p.prosecdef = true;

select cmp_ok(
  (select count(*)::int from t_set_config_calls),
  '>=',
  1,
  'Sanity check: the regexp scan actually finds the known set_config() call site (moderate_message)'
);

select is(
  (
    select bool_and(
      call !~ '\|\|'        -- no string concatenation building an argument
      and call !~ 'NEW\.'    -- no reference to the triggering row's own data
      and call !~ '\$\d'     -- no reference to a function parameter ($1, $2, ...)
    )
    from t_set_config_calls
  ),
  true,
  'Every set_config() call in a SECURITY DEFINER function uses fixed string-literal arguments only'
);

select * from finish();
rollback;
