-- Column-level guards that RLS's row-level USING/WITH CHECK can't express
-- on its own (comparing NEW vs OLD, enforcing specific state transitions).
--
-- Both trigger functions below are deliberately SECURITY INVOKER (the
-- default — no `security definer` clause), and the internal-write
-- exemptions in each check `current_user = 'postgres'` rather than a
-- session GUC. That distinction matters: a session GUC (e.g.
-- `set_config('app.foo', 'on', true)`) is callable by any role, including
-- an ordinary `authenticated` client running raw SQL — trusting one as a
-- security boundary is forgeable. `current_user` is not: PostgREST
-- clients run as `authenticated`/`anon` and cannot `SET ROLE postgres`
-- (no membership), so the only way current_user reads 'postgres' inside
-- these triggers is a statement that was itself issued as postgres —
-- app_private.moderate_message() (SECURITY DEFINER, owned by postgres)
-- for the profiles case, and pg_cron jobs (which run natively as
-- postgres) for the topics case. Neither trigger needed SECURITY DEFINER
-- for its own logic: every SELECT here is either self-lookup (auth.uid(),
-- always allowed under RLS) or fails safe under RLS when the target row
-- isn't visible to the caller (see enforce_topic_changes below).

-- ---------------------------------------------------------------------
-- profiles: only RSAMDIO may change role/district. District admins may
-- flip status pending -> active|rejected for a plain 'user' in their own
-- district, and nothing else. Self can only touch display_name/email.
-- ---------------------------------------------------------------------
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
       or NEW.violation_count <> OLD.violation_count then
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
       or NEW.violation_count <> OLD.violation_count then
      raise exception 'You cannot change your own role, status, district, or violation count';
    end if;
    return NEW;
  end if;

  raise exception 'Not authorized to modify this profile';
end;
$func$;

create trigger profiles_guard_update
  before update on public.profiles
  for each row execute function app_private.enforce_profile_changes();

-- ---------------------------------------------------------------------
-- topics: only the requester's own district admin or RSAMDIO may approve
-- or reject a pending topic. expires_at/approved_by/approved_at are always
-- computed here (fixed 48h from approval), never taken from client input.
-- housekeeping_expired (UI/ops metadata, never a visibility gate — see
-- app_private.can_view_topic) is reserved for the postgres-run pg_cron
-- job; no client-facing branch below may change it, including the topic
-- owner's own branch.
-- ---------------------------------------------------------------------
create or replace function app_private.enforce_topic_changes()
returns trigger
language plpgsql
set search_path = pg_catalog, public
as $func$
declare
  v_caller record;
  v_requester_district uuid;
begin
  if current_user = 'postgres' then
    if NEW.status <> OLD.status
       or NEW.requested_by <> OLD.requested_by
       or NEW.approved_by is distinct from OLD.approved_by
       or NEW.approved_at is distinct from OLD.approved_at
       or NEW.expires_at is distinct from OLD.expires_at
       or NEW.title <> OLD.title
       or NEW.description is distinct from OLD.description then
      raise exception 'Internal housekeeping write may only change housekeeping_expired';
    end if;
    return NEW;
  end if;

  if NEW.housekeeping_expired <> OLD.housekeeping_expired then
    raise exception 'housekeeping_expired may only be changed by the internal housekeeping job';
  end if;

  select role, status, district_id into v_caller
  from public.profiles where id = auth.uid();

  if v_caller.role = 'rsamdio' and v_caller.status = 'active' then
    -- unrestricted, falls through to the transition checks below
  elsif v_caller.role = 'district_admin' and v_caller.status = 'active' then
    select district_id into v_requester_district
    from public.profiles where id = OLD.requested_by;

    if v_requester_district is distinct from v_caller.district_id then
      raise exception 'District admins may only decide on topics from their own district';
    end if;
  elsif auth.uid() = OLD.requested_by then
    if NEW.status <> OLD.status then
      raise exception 'You cannot approve or reject your own topic request';
    end if;
    return NEW;
  else
    raise exception 'Not authorized to modify this topic';
  end if;

  if NEW.status = OLD.status then
    return NEW;
  end if;

  if OLD.status <> 'pending' then
    raise exception 'Only a pending topic can be approved or rejected';
  end if;

  if NEW.status = 'live' then
    NEW.approved_by := auth.uid();
    NEW.approved_at := now();
    NEW.expires_at := now() + interval '48 hours';
  elsif NEW.status = 'rejected' then
    NEW.approved_by := auth.uid();
    NEW.approved_at := now();
    NEW.expires_at := null;
  else
    raise exception 'Invalid status transition';
  end if;

  return NEW;
end;
$func$;

create trigger topics_guard_update
  before update on public.topics
  for each row execute function app_private.enforce_topic_changes();
