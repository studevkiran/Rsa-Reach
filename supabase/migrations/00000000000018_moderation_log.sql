-- Moderation log: design-reference's district-admin.html/rsamdio-console.html
-- both mocked up a "Moderation queue" of flagged-but-pending content for
-- manual review. That doesn't match how this schema actually moderates —
-- content is blocked outright at insert time (app_private.moderate_message())
-- and there is no "flag for review" severity tier (deferred to Phase 3,
-- see SPEC.md open questions). blocked_attempts exists instead purely as
-- a read-only trail so District Admins (their own district) and RSAMDIO
-- (global) can see what the denylist is actually catching, to tune it.
create table public.blocked_attempts (
  id           uuid primary key default gen_random_uuid(),
  profile_id   uuid not null references public.profiles (id),
  -- ON DELETE SET NULL: topics are hard-purged by cron on their own
  -- retention window (00000000000010_pg_cron.sql) independent of this
  -- table's own purge below — the log entry should survive that purge,
  -- not be blocked by or cascaded from it.
  topic_id     uuid references public.topics (id) on delete set null,
  body         text not null,
  matched_term text not null,
  created_at   timestamptz not null default now()
);

create index blocked_attempts_profile_id_idx on public.blocked_attempts (profile_id);
create index blocked_attempts_created_at_idx on public.blocked_attempts (created_at);

alter table public.blocked_attempts enable row level security;

create policy blocked_attempts_select on public.blocked_attempts
  for select to authenticated
  using (
    app_private.is_rsamdio()
    or (
      app_private.is_active_district_admin()
      and exists (
        select 1 from public.profiles p
        where p.id = blocked_attempts.profile_id
          and p.district_id = app_private.current_district()
      )
    )
  );

-- No insert/update/delete policy for any client role — only the
-- SECURITY DEFINER moderation trigger below ever writes here (as
-- postgres, which bypasses RLS same as every other internal write in
-- this schema).
grant select on public.blocked_attempts to authenticated;

-- ---------------------------------------------------------------------
-- Re-declares app_private.moderate_message() (see
-- 00000000000006_moderation.sql, re-declared for the -5 points penalty
-- in 00000000000012_points_ledger.sql) to also log a blocked_attempts
-- row on a denylist hit. Deliberately NOT logged for the rate-limit
-- branch above it — that's throttling, not a moderation match, and has
-- no matched_term to record.
-- ---------------------------------------------------------------------
create or replace function app_private.moderate_message()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public, extensions
as $func$
declare
  v_rate_limit int;
  v_recent_count int;
  v_hit text;
  v_normalized text;
  v_threshold int;
begin
  perform set_config('app.moderation_block_reason', '', true);

  if not app_private.is_active() then
    raise exception 'Only active users may post messages';
  end if;

  if NEW.sender_id is distinct from auth.uid() then
    raise exception 'Cannot post messages on behalf of another user';
  end if;

  select coalesce((value->>'value')::int, 10) into v_rate_limit
  from public.config where key = 'message_rate_limit_per_minute';
  v_rate_limit := coalesce(v_rate_limit, 10);

  select count(*) into v_recent_count
  from public.messages
  where sender_id = NEW.sender_id
    and created_at > now() - interval '60 seconds';

  if v_recent_count >= v_rate_limit then
    perform set_config('app.moderation_block_reason', 'rate_limited', true);
    return null;
  end if;

  v_normalized := app_private.normalize_moderation_text(NEW.body);

  select term into v_hit
  from public.denylist
  where v_normalized ~ ('\y' || regexp_replace(term, '\s+', '\\s+', 'g') || '\y')
  limit 1;

  if v_hit is null then
    return NEW;
  end if;

  select coalesce((value->>'value')::int, 3) into v_threshold
  from public.config where key = 'violation_suspend_threshold';
  v_threshold := coalesce(v_threshold, 3);

  with updated as (
    update public.profiles
    set violation_count = violation_count + 1,
        status = case
          when violation_count + 1 >= v_threshold and status = 'active' then 'suspended'
          else status
        end,
        updated_at = now()
    where id = NEW.sender_id
    returning id, district_id, status
  )
  insert into public.notifications (district_id, title, body)
  select district_id, 'User auto-suspended',
    'Profile ' || id || ' was auto-suspended after repeated moderation violations.'
  from updated where status = 'suspended';

  insert into public.blocked_attempts (profile_id, topic_id, body, matched_term)
  values (NEW.sender_id, NEW.topic_id, NEW.body, v_hit);

  perform app_private.award_points(NEW.sender_id, 'moderation_penalty', -5, NEW.id);

  perform set_config('app.moderation_block_reason', 'blocked_content', true);
  return null;
end;
$func$;

-- Re-declares app_private.enforce_profile_changes once more (see
-- 00000000000017_profile_edit_approval.sql) to drop the "internal write
-- may not decrease violation_count" guard. That check held universally
-- while the only internal writer was app_private.moderate_message()
-- (which only ever increments). clear_violation() below is a deliberate,
-- RSAMDIO-gated exception that must legitimately zero it — it carries
-- its own is_rsamdio() authorization check, so the blanket trigger-level
-- protection is no longer correct to keep as an absolute rule.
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
-- Clears a false-positive suspension: zeroes violation_count and, if the
-- profile is currently suspended, reactivates it. RSAMDIO-only —
-- suspension state changes all sit at one level; a District Admin can
-- see this log for their own district (blocked_attempts_select above)
-- and raise it with RSAMDIO, but cannot suspend, reactivate, or clear
-- violations themselves.
--
-- Awards a single fixed +5 'correction' ledger row, not a per-violation
-- reversal — a user may have accrued several -5 moderation_penalty rows
-- before crossing the suspend threshold; this is a deliberate, visible
-- "this suspension was a false positive" note in the ledger, not an
-- attempt to exactly zero out the historical penalty total.
-- ---------------------------------------------------------------------
create or replace function public.clear_violation(p_profile_id uuid, p_reason text default null)
returns table (ok boolean, reason text)
language plpgsql
security definer
set search_path = pg_catalog, public
as $func$
declare
  v_was_suspended boolean;
begin
  if not app_private.is_rsamdio() then
    return query select false, 'not_authorized';
    return;
  end if;

  select (status = 'suspended') into v_was_suspended
  from public.profiles where id = p_profile_id;

  if not found then
    return query select false, 'profile_not_found';
    return;
  end if;

  update public.profiles
  set violation_count = 0,
      status = case when status = 'suspended' then 'active' else status end,
      updated_at = now()
  where id = p_profile_id;

  perform app_private.award_points(p_profile_id, 'correction', 5, gen_random_uuid(), auth.uid());

  insert into public.audit_log (actor_id, action, target_table, target_id, metadata)
  values (
    auth.uid(), 'clear_violation', 'profiles', p_profile_id,
    jsonb_build_object('reason', p_reason, 'was_suspended', v_was_suspended)
  );

  return query select true, null::text;
end;
$func$;

revoke all on function public.clear_violation(uuid, text) from public, anon;
grant execute on function public.clear_violation(uuid, text) to authenticated;

-- Purges blocked_attempts on the same config-driven retention window as
-- expired topic content (content_retention_days), independent of the
-- topics purge job above — this table's own created_at drives it.
select cron.schedule(
  'purge-old-blocked-attempts',
  '0 3 * * *',
  $$
  with retention as (
    select coalesce((value->>'value')::int, 90) as days
    from public.config
    where key = 'content_retention_days'
  )
  delete from public.blocked_attempts
  using retention
  where blocked_attempts.created_at < now() - (retention.days || ' days')::interval;
  $$
);
