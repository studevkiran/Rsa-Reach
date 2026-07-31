-- pg_cron: a housekeeping flag flip (UI/ops signal only, never a
-- visibility gate — RLS reads expires_at live, see app_private.can_view_topic)
-- and the hard-purge of expired content past its retention window.
create extension if not exists pg_cron;

-- Purge needs to remove messages before their topic (or rely on cascade).
-- topic_participation deliberately has no FK to topics (see
-- 00000000000009_leaderboard.sql), so purging never touches leaderboard
-- history.
alter table public.messages
  drop constraint messages_topic_id_fkey,
  add constraint messages_topic_id_fkey
    foreign key (topic_id) references public.topics (id) on delete cascade;

-- Flips the UI-facing flag every 10 minutes. Nothing reads this column to
-- decide visibility; app_private.can_view_topic checks expires_at > now()
-- directly, live, every time.
--
-- pg_cron jobs run natively as the 'postgres' role, which is exactly the
-- (unforgeable) signal app_private.enforce_topic_changes checks to allow
-- a housekeeping_expired-only write through the topics guard trigger — no
-- session GUC needed, since current_user already reads 'postgres' for
-- this job with no extra step.
select cron.schedule(
  'flip-expired-topics-housekeeping-flag',
  '*/10 * * * *',
  $$
  update public.topics
  set housekeeping_expired = true
  where status = 'live'
    and expires_at is not null
    and expires_at <= now()
    and housekeeping_expired = false;
  $$
);

-- Hard-purges topics (and, via cascade, their messages) once they've been
-- expired for longer than content_retention_days (config-driven, default
-- 90 — see 00000000000007_seed_config.sql). Runs once daily.
select cron.schedule(
  'purge-expired-content',
  '0 3 * * *',
  $$
  with retention as (
    select coalesce((value->>'value')::int, 90) as days
    from public.config
    where key = 'content_retention_days'
  )
  delete from public.topics
  using retention
  where topics.status = 'live'
    and topics.expires_at is not null
    and topics.expires_at < now() - (retention.days || ' days')::interval;
  $$
);
