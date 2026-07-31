-- SECURITY DEFINER helpers that resolve the caller's role/district/status.
--
-- WHY: an RLS policy on `profiles` that queries `profiles` recurses. These
-- functions are owned by the migration role (table owner), so as
-- SECURITY DEFINER they read profiles bypassing RLS entirely instead of
-- re-entering it. `set search_path` pins the resolution path so a
-- same-named object earlier in a caller's search_path can't hijack them.

create or replace function app_private.current_profile()
returns public.profiles
language sql
security definer
stable
set search_path = pg_catalog, public
as $$
  select * from public.profiles where id = auth.uid();
$$;

create or replace function app_private.current_role()
returns text
language sql
security definer
stable
set search_path = pg_catalog, public
as $$
  select role from public.profiles where id = auth.uid();
$$;

create or replace function app_private.current_status()
returns text
language sql
security definer
stable
set search_path = pg_catalog, public
as $$
  select status from public.profiles where id = auth.uid();
$$;

create or replace function app_private.current_district()
returns uuid
language sql
security definer
stable
set search_path = pg_catalog, public
as $$
  select district_id from public.profiles where id = auth.uid();
$$;

create or replace function app_private.is_active()
returns boolean
language sql
security definer
stable
set search_path = pg_catalog, public
as $$
  select exists (
    select 1 from public.profiles where id = auth.uid() and status = 'active'
  );
$$;

create or replace function app_private.is_rsamdio()
returns boolean
language sql
security definer
stable
set search_path = pg_catalog, public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and role = 'rsamdio' and status = 'active'
  );
$$;

create or replace function app_private.is_active_district_admin()
returns boolean
language sql
security definer
stable
set search_path = pg_catalog, public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and role = 'district_admin' and status = 'active'
  );
$$;

-- Can the caller currently view this topic (and by extension its messages)?
-- Centralized here so `topics` and `messages` RLS stay in sync with a
-- single definition instead of duplicating the visibility rule.
create or replace function app_private.can_view_topic(p_topic_id uuid)
returns boolean
language sql
security definer
stable
set search_path = pg_catalog, public
as $$
  select exists (
    select 1
    from public.topics t
    left join public.profiles req on req.id = t.requested_by
    where t.id = p_topic_id
    and (
      app_private.is_rsamdio()
      or t.requested_by = auth.uid()
      or (
        app_private.is_active_district_admin()
        and req.district_id = app_private.current_district()
      )
      or (
        t.status = 'live'
        and t.expires_at > now()
        and app_private.is_active()
      )
    )
  );
$$;

-- RLS policies invoke these as the querying role, so `authenticated` needs
-- both USAGE on the schema and EXECUTE on the functions, even though the
-- functions themselves run as SECURITY DEFINER. `app_private` is not in
-- PostgREST's exposed schema list, so none of this is reachable as a
-- direct RPC call regardless of these grants.
grant usage on schema app_private to authenticated;
revoke all on all functions in schema app_private from public, anon;
grant execute on all functions in schema app_private to authenticated;
alter default privileges in schema app_private grant execute on functions to authenticated;
