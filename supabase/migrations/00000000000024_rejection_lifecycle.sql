-- Two fixes to the access-request lifecycle:
--
-- 1) assign_district_admin() (00000000000022, activation attempted in
--    00000000000023) still left already-broken rows broken — 00000000000023
--    only fixed the RPC going forward, it never touched profiles that were
--    already assigned before that migration shipped. One confirmed in
--    production: a district_admin stuck at status='rejected'. Backfilled
--    below. Also strengthens the audit trail for the RPC's status change by
--    recording the previous status, not just that a change happened.
--
-- 2) A rejection is no longer a dead end: a rejected user can submit a new
--    access request (to the same district or a different one) through a
--    new resubmit_access_request() RPC, rate-limited by a config-driven
--    cooldown. Nothing is deleted — rejection_count and rejected_at track
--    the history across cycles, and reviewers see a subtle marker on any
--    pending request from someone who's been rejected before.

-- ---------------------------------------------------------------------
-- One-time data backfill for rows already broken by the pre-00000000000023
-- version of assign_district_admin(). Scoped tightly: only an assigned
-- admin/rsamdio stuck at a non-active status, which is never a legitimate
-- steady state (you cannot be the assigned admin of a district and also
-- be pending/rejected/suspended) — this is data-repair, not a new
-- capability, so it runs unconditionally rather than through the RPC.
-- ---------------------------------------------------------------------
insert into public.audit_log (actor_id, action, target_table, target_id, metadata)
select null, 'backfill_stale_admin_status', 'profiles', id,
       jsonb_build_object('previous_status', status, 'role', role)
from public.profiles
where role in ('district_admin', 'rsamdio') and status <> 'active';

update public.profiles
set status = 'active', updated_at = now()
where role in ('district_admin', 'rsamdio') and status <> 'active';

-- ---------------------------------------------------------------------
-- Schema additions for the re-request lifecycle.
-- ---------------------------------------------------------------------
alter table public.profiles
  add column rejection_count int not null default 0 check (rejection_count >= 0),
  add column rejected_at timestamptz;

insert into public.config (key, value) values
  ('rerequest_cooldown_hours', '{"value": 24}'::jsonb)
on conflict (key) do nothing;

-- ---------------------------------------------------------------------
-- Re-declares app_private.enforce_profile_changes to add a third named
-- internal-write purpose (see 00000000000022/23 for why a purpose GUC,
-- paired with the unforgeable current_user = 'postgres' signal, is safe):
-- resubmit_access_request lets a rejected user's own resubmission move
-- status rejected -> pending and change district_id, nothing else.
-- ---------------------------------------------------------------------
create or replace function app_private.enforce_profile_changes()
returns trigger
language plpgsql
set search_path = pg_catalog, public
as $func$
declare
  v_caller record;
  v_purpose text;
begin
  if current_user = 'postgres' then
    v_purpose := coalesce(current_setting('app.internal_write_purpose', true), '');

    if v_purpose = 'assign_district_admin' then
      if (NEW.status <> OLD.status and NEW.status is distinct from 'active')
         or NEW.violation_count <> OLD.violation_count
         or NEW.points_total <> OLD.points_total
         or NEW.display_name is distinct from OLD.display_name
         or NEW.prefixes is distinct from OLD.prefixes
         or NEW.club is distinct from OLD.club then
        raise exception 'Internal admin-assignment write may only change role, district, and activate the account';
      end if;
      return NEW;
    end if;

    if v_purpose = 'resubmit_access_request' then
      if NEW.role <> OLD.role
         or NEW.violation_count <> OLD.violation_count
         or NEW.points_total <> OLD.points_total
         or NEW.display_name is distinct from OLD.display_name
         or NEW.prefixes is distinct from OLD.prefixes
         or NEW.club is distinct from OLD.club
         or not (OLD.status = 'rejected' and NEW.status = 'pending') then
        raise exception 'Internal resubmission write may only move a rejected profile to pending and change its district';
      end if;
      return NEW;
    end if;

    if NEW.role <> OLD.role or NEW.district_id is distinct from OLD.district_id then
      raise exception 'Internal moderation write may not change role or district';
    end if;
    return NEW;
  end if;

  select role, status, district_id into v_caller
  from public.profiles where id = auth.uid();

  if v_caller.role = 'rsamdio' and v_caller.status = 'active' then
    return NEW;
  end if;

  if v_caller.role = 'district_admin' and v_caller.status = 'active' then
    if OLD.district_id is distinct from v_caller.district_id then
      raise exception 'District admins may not modify profiles outside their own district';
    end if;
    if OLD.role <> 'user' then
      raise exception 'District admins may only manage user accounts, not other admins';
    end if;
    if NEW.role <> OLD.role
       or NEW.district_id is distinct from OLD.district_id
       or NEW.violation_count <> OLD.violation_count
       or NEW.points_total <> OLD.points_total
       or NEW.display_name is distinct from OLD.display_name
       or NEW.prefixes is distinct from OLD.prefixes
       or NEW.club is distinct from OLD.club then
      raise exception 'District admins may only change a user''s status';
    end if;
    if not (OLD.status = 'pending' and NEW.status in ('active', 'rejected')) then
      raise exception 'District admins may only approve or reject a pending request';
    end if;
    return NEW;
  end if;

  if auth.uid() = OLD.id then
    if NEW.role <> OLD.role
       or NEW.status <> OLD.status
       or NEW.district_id is distinct from OLD.district_id
       or NEW.violation_count <> OLD.violation_count
       or NEW.points_total <> OLD.points_total
       or NEW.display_name is distinct from OLD.display_name
       or NEW.prefixes is distinct from OLD.prefixes
       or NEW.club is distinct from OLD.club then
      raise exception 'You cannot change your own role, status, district, violation count, points, or live profile fields directly — submit a pending edit instead';
    end if;
    return NEW;
  end if;

  raise exception 'Not authorized to modify this profile';
end;
$func$;

-- ---------------------------------------------------------------------
-- assign_district_admin: same behavior as 00000000000023, but the audit
-- log now records the previous status alongside the role/district change
-- ("audit-log the status change alongside the role change").
-- ---------------------------------------------------------------------
create or replace function public.assign_district_admin(p_district_id uuid, p_email text)
returns table (ok boolean, reason text)
language plpgsql
security definer
set search_path = pg_catalog, public
as $func$
declare
  v_target record;
begin
  if not app_private.is_rsamdio() then
    return query select false, 'not_authorized';
    return;
  end if;

  if not exists (select 1 from public.districts where id = p_district_id) then
    return query select false, 'district_not_found';
    return;
  end if;

  select id, status into v_target from public.profiles where email = p_email;

  if not found then
    return query select false, 'no_account';
    return;
  end if;

  perform set_config('app.internal_write_purpose', 'assign_district_admin', true);

  update public.profiles
  set role = 'district_admin', district_id = p_district_id, status = 'active', updated_at = now()
  where id = v_target.id;

  -- set_config(..., true) is transaction-local, not statement-local — an
  -- RPC call is its own transaction in production so this never leaks in
  -- practice, but clearing it explicitly avoids relying on that and keeps
  -- multiple internal writes composable within one transaction (matters
  -- for pgTAP, where a whole test file runs inside a single transaction).
  perform set_config('app.internal_write_purpose', '', true);

  insert into public.audit_log (actor_id, action, target_table, target_id, metadata)
  values (
    auth.uid(), 'assign_district_admin', 'profiles', v_target.id,
    jsonb_build_object('district_id', p_district_id, 'activated', true, 'previous_status', v_target.status)
  );

  return query select true, null::text;
end;
$func$;

revoke all on function public.assign_district_admin(uuid, text) from public, anon;
grant execute on function public.assign_district_admin(uuid, text) to authenticated;

-- ---------------------------------------------------------------------
-- reject_access_request: now also tracks rejection_count and rejected_at,
-- the latter driving resubmit_access_request()'s cooldown below.
-- ---------------------------------------------------------------------
create or replace function public.reject_access_request(p_profile_id uuid, p_reason text default null)
returns table (ok boolean, reason text)
language plpgsql
security definer
set search_path = pg_catalog, public
as $func$
declare
  v_caller record;
  v_target record;
begin
  select role, status, district_id into v_caller
  from public.profiles where id = auth.uid();

  if not (v_caller.status = 'active' and v_caller.role in ('district_admin', 'rsamdio')) then
    return query select false, 'not_authorized';
    return;
  end if;

  select status, district_id into v_target
  from public.profiles where id = p_profile_id;

  if not found then
    return query select false, 'profile_not_found';
    return;
  end if;

  if v_caller.role = 'district_admin' and v_target.district_id is distinct from v_caller.district_id then
    return query select false, 'not_authorized';
    return;
  end if;

  if v_target.status <> 'pending' then
    return query select false, 'not_pending';
    return;
  end if;

  update public.profiles
  set status = 'rejected', rejection_count = rejection_count + 1, rejected_at = now(), updated_at = now()
  where id = p_profile_id;

  insert into public.audit_log (actor_id, action, target_table, target_id, metadata)
  values (auth.uid(), 'reject_access_request', 'profiles', p_profile_id, jsonb_build_object('reason', p_reason));

  return query select true, null::text;
end;
$func$;

revoke all on function public.reject_access_request(uuid, text) from public, anon;
grant execute on function public.reject_access_request(uuid, text) to authenticated;

-- ---------------------------------------------------------------------
-- Lets a rejected user submit a new access request themselves — to the
-- same district or a different one — instead of a rejection being
-- permanent. Rate-limited by the 'rerequest_cooldown_hours' config value
-- (default 24h), measured from rejected_at. Nothing is deleted: this is
-- the same profile row moving rejected -> pending again, so
-- rejection_count and rejected_at (untouched here — only reject sets
-- them) keep the full history across cycles.
-- ---------------------------------------------------------------------
create or replace function public.resubmit_access_request(p_district_id uuid)
returns table (ok boolean, reason text)
language plpgsql
security definer
set search_path = pg_catalog, public
as $func$
declare
  v_caller record;
  v_cooldown_hours numeric;
begin
  select status, rejected_at into v_caller
  from public.profiles where id = auth.uid();

  if not found or v_caller.status <> 'rejected' then
    return query select false, 'not_rejected';
    return;
  end if;

  if not exists (select 1 from public.districts where id = p_district_id) then
    return query select false, 'district_not_found';
    return;
  end if;

  select coalesce((value->>'value')::numeric, 24) into v_cooldown_hours
  from public.config where key = 'rerequest_cooldown_hours';
  v_cooldown_hours := coalesce(v_cooldown_hours, 24);

  if v_caller.rejected_at is not null and now() < v_caller.rejected_at + (v_cooldown_hours || ' hours')::interval then
    return query select false, 'cooldown_active';
    return;
  end if;

  perform set_config('app.internal_write_purpose', 'resubmit_access_request', true);

  update public.profiles
  set status = 'pending', district_id = p_district_id, updated_at = now()
  where id = auth.uid();

  perform set_config('app.internal_write_purpose', '', true);

  insert into public.audit_log (actor_id, action, target_table, target_id, metadata)
  values (auth.uid(), 'resubmit_access_request', 'profiles', auth.uid(), jsonb_build_object('district_id', p_district_id));

  return query select true, null::text;
end;
$func$;

revoke all on function public.resubmit_access_request(uuid) from public, anon;
grant execute on function public.resubmit_access_request(uuid) to authenticated;
