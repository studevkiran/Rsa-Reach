-- audit_log (append-only, RSAMDIO-readable) + points_ledger (append-only,
-- SECURITY DEFINER-write-only) + a rebuildable cached total on profiles.
-- See SPEC.md PHASE 2: POINTS AND LEADERBOARD SCORING, "Points ledger
-- architecture".

create table public.audit_log (
  id           uuid primary key default gen_random_uuid(),
  actor_id     uuid references public.profiles (id),
  action       text not null,
  target_table text,
  target_id    uuid,
  metadata     jsonb,
  created_at   timestamptz not null default now()
);

alter table public.audit_log enable row level security;

create policy audit_log_select_rsamdio on public.audit_log
  for select to authenticated
  using (app_private.is_rsamdio());

-- No insert/update/delete policy for any client role, including
-- RSAMDIO: writes only happen via SECURITY DEFINER functions (owned by
-- postgres, bypassing RLS through table ownership), never directly.
grant select on public.audit_log to authenticated;

create table public.points_ledger (
  id          uuid primary key default gen_random_uuid(),
  profile_id  uuid not null references public.profiles (id),
  reason_code text not null check (reason_code in (
    'topic_participation', 'proposal_vote', 'proposal_won',
    'upvote_received', 'admin_highlight', 'moderation_penalty', 'correction'
  )),
  points      int not null,
  -- What this award is keyed to (topic id, proposal id, message id, or a
  -- fresh id for one-off penalties/corrections) — paired with
  -- (profile_id, reason_code) below as the anti-replay guarantee.
  reference   uuid not null,
  awarded_by  uuid references public.profiles (id),
  created_at  timestamptz not null default now(),
  unique (profile_id, reason_code, reference)
);

create index points_ledger_profile_id_idx on public.points_ledger (profile_id);

alter table public.points_ledger enable row level security;

create policy points_ledger_select on public.points_ledger
  for select to authenticated
  using (profile_id = auth.uid() or app_private.is_rsamdio());

-- Deliberately no insert/update/delete policy for ANY role, including
-- RSAMDIO: append-only, and the only writer is app_private.award_points()
-- below.
grant select on public.points_ledger to authenticated;

-- Cached, fast-to-read total. Always rebuildable from points_ledger (see
-- reconcile_points_totals below) — this column is a derived cache, never
-- a second source of truth.
alter table public.profiles add column points_total integer not null default 0;

-- Re-declares app_private.enforce_profile_changes (originally in
-- 00000000000005_guard_triggers.sql) now that points_total exists, adding
-- it to the protected-columns list for the district_admin and self
-- branches — without this, an ordinary user's own-profile update (e.g.
-- changing display_name) could silently smuggle an arbitrary
-- points_total alongside it, since that branch didn't know the column
-- existed when it was first written. The current_user = 'postgres'
-- branch is deliberately left unrestricted on this column: that's the
-- trusted path app_private.apply_points_to_cache() (below) writes
-- through.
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
       or NEW.points_total <> OLD.points_total then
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
       or NEW.points_total <> OLD.points_total then
      raise exception 'You cannot change your own role, status, district, or violation count';
    end if;
    return NEW;
  end if;

  raise exception 'Not authorized to modify this profile';
end;
$func$;

-- ---------------------------------------------------------------------
-- The only path that may ever write to points_ledger. Verifies the
-- target profile is currently active (suspended/pending/rejected users
-- have points frozen — no accrual) and relies on the UNIQUE constraint
-- (ON CONFLICT DO NOTHING) to make every award idempotent: calling this
-- twice for the same (profile, reason, reference) has no additional
-- effect. Not exposed to PostgREST (no grants to authenticated/anon) —
-- only callable from other SECURITY DEFINER functions/triggers.
-- ---------------------------------------------------------------------
create or replace function app_private.award_points(
  p_profile_id uuid,
  p_reason_code text,
  p_points int,
  p_reference uuid,
  p_awarded_by uuid default null
)
returns void
language plpgsql
security definer
set search_path = pg_catalog, public
as $func$
begin
  if not exists (
    select 1 from public.profiles where id = p_profile_id and status = 'active'
  ) then
    return;
  end if;

  insert into public.points_ledger (profile_id, reason_code, points, reference, awarded_by)
  values (p_profile_id, p_reason_code, p_points, p_reference, p_awarded_by)
  on conflict (profile_id, reason_code, reference) do nothing;
end;
$func$;

revoke all on function app_private.award_points(uuid, text, int, uuid, uuid) from public, anon, authenticated;

-- Maintains profiles.points_total. points_ledger is append-only, so this
-- only ever needs to handle INSERT. Runs with current_user = 'postgres'
-- (SECURITY DEFINER), which is exactly what
-- app_private.enforce_profile_changes' internal-write check trusts.
create or replace function app_private.apply_points_to_cache()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public
as $func$
begin
  update public.profiles
  set points_total = points_total + NEW.points
  where id = NEW.profile_id;
  return NEW;
end;
$func$;

create trigger points_ledger_apply_cache
  after insert on public.points_ledger
  for each row execute function app_private.apply_points_to_cache();

-- Re-declares app_private.record_topic_participation (originally in
-- 00000000000009_leaderboard.sql) now that award_points exists, adding
-- the +10 participation award. reference = topic_id (not month-bucketed
-- like topic_participation's own PK — a topic only ever lives 48 hours,
-- so "once per topic" and "once per topic per month" coincide in
-- practice, and points_ledger's own UNIQUE(profile_id, reason_code,
-- reference) is what actually guarantees a second message in the same
-- topic never awards a second +10, independent of the topic_participation
-- table's own dedup).
create or replace function app_private.record_topic_participation()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public
as $func$
begin
  insert into public.topic_participation (profile_id, topic_id, participated_month)
  values (NEW.sender_id, NEW.topic_id, date_trunc('month', NEW.created_at)::date)
  on conflict (profile_id, topic_id, participated_month) do nothing;

  perform app_private.award_points(NEW.sender_id, 'topic_participation', 10, NEW.topic_id);

  return NEW;
end;
$func$;

-- Re-declares app_private.moderate_message (originally in
-- 00000000000006_moderation.sql) now that award_points exists, adding the
-- -5 moderation_penalty award on a denylist block. Only the denylist
-- branch awards a penalty — rate-limiting is a throttle, not a
-- punishment, so it does not. reference = NEW.id: column defaults
-- (gen_random_uuid()) are applied to NEW before a BEFORE trigger runs
-- even though this row is never actually inserted (RETURN NULL skips
-- it), so NEW.id is already a fresh, real UUID here — a natural,
-- always-unique reference per blocked attempt.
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

  perform app_private.award_points(NEW.sender_id, 'moderation_penalty', -5, NEW.id);

  perform set_config('app.moderation_block_reason', 'blocked_content', true);
  return null;
end;
$func$;

-- ---------------------------------------------------------------------
-- Reconciliation: recompute each profile's true total straight from the
-- ledger and report any row where the cache disagrees. RSAMDIO-only.
-- Read-only (reports drift; does not silently self-heal) so a discovered
-- mismatch is always a deliberate, visible admin decision to fix.
-- ---------------------------------------------------------------------
create or replace function public.reconcile_points_totals()
returns table (profile_id uuid, cached_total int, ledger_total bigint, drift bigint)
language plpgsql
security definer
stable
set search_path = pg_catalog, public
as $func$
begin
  if not app_private.is_rsamdio() then
    raise exception 'Only RSAMDIO may run points reconciliation';
  end if;

  return query
  select
    p.id,
    p.points_total,
    coalesce(sum(pl.points), 0)::bigint,
    (p.points_total - coalesce(sum(pl.points), 0))::bigint
  from public.profiles p
  left join public.points_ledger pl on pl.profile_id = p.id
  group by p.id, p.points_total
  having p.points_total <> coalesce(sum(pl.points), 0);
end;
$func$;

revoke all on function public.reconcile_points_totals() from public, anon;
grant execute on function public.reconcile_points_totals() to authenticated;
