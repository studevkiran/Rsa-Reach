-- Product decision (see SPEC.md PHASE 2: POINTS AND LEADERBOARD SCORING):
-- District Admins and RSAMDIO no longer appear in get_leaderboard()'s
-- ranked output. They moderate the sessions, approve the topics, can
-- award an admin highlight for +15, and can clear violations — they
-- should not also compete in a ranking those powers influence.
--
-- Deliberately NOT touched: topic_participation (00000000000009) and
-- points_ledger (00000000000012) recording. Admins still earn normally;
-- only the ranked query result is filtered. This means a District Admin
-- or RSAMDIO demoted back to a plain user resumes appearing in rankings
-- immediately, with their full accumulated history already intact — no
-- backfill needed, because nothing was ever withheld from those tables.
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
    where p.role = 'user'
      and (p_district_id is null or p.district_id = p_district_id)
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
