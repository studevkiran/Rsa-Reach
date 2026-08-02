-- Wraps the access-request approve/reject and district-admin-assignment
-- actions in SECURITY DEFINER RPCs, matching the pattern already used by
-- approve_profile_edit()/reject_profile_edit()/clear_violation(): an
-- explicit authorization check, a clean {ok, reason} return instead of a
-- silently-zero-rows update, and an audit_log entry. Previously these
-- three actions were plain client-side UPDATEs relying on RLS + the
-- profiles guard trigger alone; that still worked (RLS is still the real
-- boundary), but gave the frontend no reliable way to distinguish "denied"
-- from "nothing matched" and left no audit trail.

-- Re-declares app_private.enforce_profile_changes (see
-- 00000000000018_moderation_log.sql) to give assign_district_admin()
-- below a scoped exemption from the internal-write branch's "may not
-- change role or district" rule. That rule exists to stop
-- app_private.moderate_message() from ever smuggling a role/district
-- change through a user's own row (moderate_message runs as postgres,
-- inside the self-branch's blanket restriction it would otherwise hit) —
-- it was never meant to block a *different*, independently-authorized
-- internal writer whose entire job is changing role and district_id.
-- current_user = 'postgres' alone can't distinguish which SECURITY
-- DEFINER function is calling, so assign_district_admin() sets a
-- transaction-local GUC right before its UPDATE, checked here. This is
-- safe unlike a bare GUC check: current_user only reads 'postgres' for a
-- statement that genuinely originated inside a SECURITY DEFINER function
-- owned by postgres — an ordinary authenticated client can set the GUC
-- to anything it likes, but can never make current_user read 'postgres'
-- to go with it (no role membership), so the GUC only means something
-- when paired with that already-unforgeable signal.
create or replace function app_private.enforce_profile_changes()
returns trigger
language plpgsql
set search_path = pg_catalog, public
as $func$
declare
  v_caller record;
begin
  if current_user = 'postgres' then
    if coalesce(current_setting('app.internal_write_purpose', true), '') = 'assign_district_admin' then
      if NEW.status <> OLD.status
         or NEW.violation_count <> OLD.violation_count
         or NEW.points_total <> OLD.points_total
         or NEW.display_name is distinct from OLD.display_name
         or NEW.prefixes is distinct from OLD.prefixes
         or NEW.club is distinct from OLD.club then
        raise exception 'Internal admin-assignment write may only change role and district';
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
-- Approves a pending access request. Callable by the target's own
-- District Admin or by RSAMDIO. No-ops with reason='not_pending' if the
-- target isn't currently pending (avoids a stale double-click silently
-- re-approving/relogging an already-decided request).
-- ---------------------------------------------------------------------
create or replace function public.approve_access_request(p_profile_id uuid)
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

  update public.profiles set status = 'active', updated_at = now() where id = p_profile_id;

  insert into public.audit_log (actor_id, action, target_table, target_id)
  values (auth.uid(), 'approve_access_request', 'profiles', p_profile_id);

  return query select true, null::text;
end;
$func$;

revoke all on function public.approve_access_request(uuid) from public, anon;
grant execute on function public.approve_access_request(uuid) to authenticated;

-- ---------------------------------------------------------------------
-- Rejects a pending access request. Same authorization as approve above.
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

  update public.profiles set status = 'rejected', updated_at = now() where id = p_profile_id;

  insert into public.audit_log (actor_id, action, target_table, target_id, metadata)
  values (auth.uid(), 'reject_access_request', 'profiles', p_profile_id, jsonb_build_object('reason', p_reason));

  return query select true, null::text;
end;
$func$;

revoke all on function public.reject_access_request(uuid, text) from public, anon;
grant execute on function public.reject_access_request(uuid, text) to authenticated;

-- ---------------------------------------------------------------------
-- Assigns (or moves) the district_admin role to an existing member found
-- by email. RSAMDIO-only, matching every other role/district assignment
-- in this schema (the profiles guard trigger's district_admin branch
-- can't change role or district_id at all — only RSAMDIO's branch can).
-- Returns reason='no_account' rather than inventing an invitation record
-- for an email that hasn't signed in yet — there is no invitations
-- mechanism in this schema (see the district-admin/rsamdio-console port).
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

  select id into v_target from public.profiles where email = p_email;

  if not found then
    return query select false, 'no_account';
    return;
  end if;

  perform set_config('app.internal_write_purpose', 'assign_district_admin', true);

  update public.profiles
  set role = 'district_admin', district_id = p_district_id, updated_at = now()
  where id = v_target.id;

  insert into public.audit_log (actor_id, action, target_table, target_id, metadata)
  values (auth.uid(), 'assign_district_admin', 'profiles', v_target.id, jsonb_build_object('district_id', p_district_id));

  return query select true, null::text;
end;
$func$;

revoke all on function public.assign_district_admin(uuid, text) from public, anon;
grant execute on function public.assign_district_admin(uuid, text) to authenticated;
