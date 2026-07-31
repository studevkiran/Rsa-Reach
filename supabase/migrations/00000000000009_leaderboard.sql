-- Leaderboard: distinct topics participated in, monthly and all-time.
--
-- WHY a separate table instead of counting messages/topics directly: (1)
-- expired topics are invisible to normal users under RLS, so a plain
-- `count(distinct topic_id)` from a client's own perspective would always
-- read zero for content they can no longer see; (2) expired content is
-- hard-purged after the retention window, so even a SECURITY DEFINER
-- function counting messages directly would lose all-time history once
-- old topics/messages are deleted. topic_participation is a durable,
-- content-free record (just profile_id/topic_id/month) maintained by a
-- trigger and deliberately has no FK to topics, so purging topics/messages
-- never touches it.
create table public.topic_participation (
  profile_id          uuid not null references public.profiles (id),
  topic_id            uuid not null,
  participated_month  date not null,
  created_at          timestamptz not null default now(),
  primary key (profile_id, topic_id, participated_month)
);

create index topic_participation_profile_idx on public.topic_participation (profile_id);

-- No RLS policies at all: this table is never read directly by clients,
-- only through the SECURITY DEFINER get_leaderboard() function below,
-- which exposes counts, not the underlying rows.
alter table public.topic_participation enable row level security;

-- Maintained by a trigger, not by clients directly (no grants below).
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
  return NEW;
end;
$func$;

-- AFTER INSERT: a message the moderation BEFORE trigger skipped (RETURN
-- NULL) never reaches an AFTER trigger, so only genuinely posted messages
-- ever count as participation.
create trigger messages_record_participation
  after insert on public.messages
  for each row execute function app_private.record_topic_participation();

-- ---------------------------------------------------------------------
-- get_leaderboard: ranked distinct-topic counts, global or district-
-- scoped, monthly or all-time. Ties share a rank (RANK(), not
-- ROW_NUMBER()). Each row's is_self flag is how a client finds "my rank"
-- without a second round trip. Only participants (topic_count > 0) are
-- returned, so an empty result is exactly the leaderboard's empty state.
-- ---------------------------------------------------------------------
create or replace function public.get_leaderboard(
  p_district_id uuid default null,
  p_period text default 'alltime',
  p_month date default null
)
returns table (
  profile_id    uuid,
  display_name  text,
  district_id   uuid,
  topic_count   bigint,
  rank          bigint,
  is_self       boolean
)
language plpgsql
security definer
stable
set search_path = pg_catalog, public
as $func$
begin
  if not (app_private.is_active() or app_private.is_rsamdio()) then
    raise exception 'Only active users may view the leaderboard';
  end if;

  if p_period not in ('alltime', 'monthly') then
    raise exception 'p_period must be ''alltime'' or ''monthly''';
  end if;

  return query
  with scoped as (
    select tp.profile_id, tp.topic_id
    from public.topic_participation tp
    join public.profiles p on p.id = tp.profile_id
    where (p_district_id is null or p.district_id = p_district_id)
      and (
        p_period = 'alltime'
        or tp.participated_month = coalesce(p_month, date_trunc('month', now())::date)
      )
  ),
  counts as (
    select scoped.profile_id, count(distinct scoped.topic_id) as topic_count
    from scoped
    group by scoped.profile_id
  )
  select
    p.id,
    p.display_name,
    p.district_id,
    c.topic_count,
    rank() over (order by c.topic_count desc),
    p.id = auth.uid()
  from counts c
  join public.profiles p on p.id = c.profile_id
  order by c.topic_count desc, p.display_name asc;
end;
$func$;

revoke all on function public.get_leaderboard(uuid, text, date) from public, anon;
grant execute on function public.get_leaderboard(uuid, text, date) to authenticated;
