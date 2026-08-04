-- Bug fix: assign_district_admin() set role and district_id but left
-- status untouched, so promoting a still-pending or previously-rejected
-- profile to district_admin left them stuck (requireActiveUser() in
-- auth-guard.js redirects anything non-'active' to pending-review.html —
-- they'd never actually reach district-admin.html despite showing as
-- "assigned" in the console). Assigning someone as district admin is
-- itself a form of approval, so it should activate them too.

-- Re-declares app_private.enforce_profile_changes's assign_district_admin
-- branch (00000000000022) to also permit the status change to 'active'
-- that the RPC below now makes alongside role/district_id. Still narrow:
-- only a transition TO 'active' is allowed here, not an arbitrary status
-- change — this branch's whole job is "assign this district's admin",
-- not general status editing.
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
  set role = 'district_admin', district_id = p_district_id, status = 'active', updated_at = now()
  where id = v_target.id;

  insert into public.audit_log (actor_id, action, target_table, target_id, metadata)
  values (auth.uid(), 'assign_district_admin', 'profiles', v_target.id, jsonb_build_object('district_id', p_district_id, 'activated', true));

  return query select true, null::text;
end;
$func$;

revoke all on function public.assign_district_admin(uuid, text) from public, anon;
grant execute on function public.assign_district_admin(uuid, text) to authenticated;
