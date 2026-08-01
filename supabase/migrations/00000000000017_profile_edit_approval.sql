-- Profile display fields ported from design-reference/profile.html
-- (prefix like "Rtr."/"PHF", club name), plus a pending-edit approval
-- workflow. These are effectively self-asserted credentials — a user
-- claiming "PDG" or a club they don't belong to would make the profile
-- card worthless as one — so a user may never write the live columns
-- directly. They may only propose new values via the pending_* columns;
-- only approve_profile_edit()/reject_profile_edit() below (their own
-- District Admin, or RSAMDIO) can move a pending value into its live
-- counterpart.
--
-- Exception: the initial access request (profiles_insert_self, see
-- 00000000000004_rls_policies.sql) sets display_name/club directly at
-- INSERT time — this trigger only fires BEFORE UPDATE, so that first
-- write is untouched and reviewed as part of the account approval itself.
alter table public.profiles
  add column prefixes text[] not null default '{}',
  add column club text,
  add column pending_display_name text,
  add column pending_prefixes text[],
  add column pending_club text,
  add column pending_submitted_at timestamptz;

-- Re-declares app_private.enforce_profile_changes (originally
-- 00000000000005_guard_triggers.sql, re-declared for points_total in
-- 00000000000012_points_ledger.sql) to also block a user (and a District
-- Admin acting on a user) from writing live display_name/prefixes/club
-- directly. pending_* columns are deliberately left unrestricted for
-- self — that's the proposal a user is allowed to submit.
create or replace function app_private.enforce_profile_changes()
returns trigger
language plpgsql
set search_path = pg_catalog, public
as $func$
declare
  v_caller record;
begin
  if current_user = 'postgres' then
    if NEW.role <> OLD.role or NEW.district_id is distinct from OLD.district_id then
      raise exception 'Internal moderation write may not change role or district';
    end if;
    if NEW.violation_count < OLD.violation_count then
      raise exception 'Internal moderation write may not decrease violation count';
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
-- Applies a user's pending profile edit and clears the pending_*
-- columns. Callable by the target's own District Admin or RSAMDIO.
-- SECURITY DEFINER: the resulting UPDATE runs as postgres, which is the
-- internal-write branch above that leaves display_name/prefixes/club
-- unrestricted (it only ever checks role/district_id/violation_count).
-- ---------------------------------------------------------------------
create or replace function public.approve_profile_edit(p_profile_id uuid)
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

  select district_id, pending_submitted_at, pending_display_name, pending_prefixes, pending_club
    into v_target
  from public.profiles where id = p_profile_id;

  if not found then
    return query select false, 'profile_not_found';
    return;
  end if;

  if v_caller.role = 'district_admin' and v_target.district_id is distinct from v_caller.district_id then
    return query select false, 'not_authorized';
    return;
  end if;

  if v_target.pending_submitted_at is null then
    return query select false, 'no_pending_edit';
    return;
  end if;

  update public.profiles
  set display_name = coalesce(v_target.pending_display_name, display_name),
      prefixes = coalesce(v_target.pending_prefixes, prefixes),
      club = coalesce(v_target.pending_club, club),
      pending_display_name = null,
      pending_prefixes = null,
      pending_club = null,
      pending_submitted_at = null,
      updated_at = now()
  where id = p_profile_id;

  insert into public.audit_log (actor_id, action, target_table, target_id, metadata)
  values (
    auth.uid(), 'approve_profile_edit', 'profiles', p_profile_id,
    jsonb_build_object(
      'display_name', v_target.pending_display_name,
      'prefixes', v_target.pending_prefixes,
      'club', v_target.pending_club
    )
  );

  return query select true, null::text;
end;
$func$;

revoke all on function public.approve_profile_edit(uuid) from public, anon;
grant execute on function public.approve_profile_edit(uuid) to authenticated;

-- ---------------------------------------------------------------------
-- Discards a user's pending profile edit without applying it. Same
-- authorization as approve_profile_edit().
-- ---------------------------------------------------------------------
create or replace function public.reject_profile_edit(p_profile_id uuid, p_reason text default null)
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

  select district_id, pending_submitted_at into v_target
  from public.profiles where id = p_profile_id;

  if not found then
    return query select false, 'profile_not_found';
    return;
  end if;

  if v_caller.role = 'district_admin' and v_target.district_id is distinct from v_caller.district_id then
    return query select false, 'not_authorized';
    return;
  end if;

  if v_target.pending_submitted_at is null then
    return query select false, 'no_pending_edit';
    return;
  end if;

  update public.profiles
  set pending_display_name = null,
      pending_prefixes = null,
      pending_club = null,
      pending_submitted_at = null,
      updated_at = now()
  where id = p_profile_id;

  insert into public.audit_log (actor_id, action, target_table, target_id, metadata)
  values (auth.uid(), 'reject_profile_edit', 'profiles', p_profile_id, jsonb_build_object('reason', p_reason));

  return query select true, null::text;
end;
$func$;

revoke all on function public.reject_profile_edit(uuid, text) from public, anon;
grant execute on function public.reject_profile_edit(uuid, text) to authenticated;
